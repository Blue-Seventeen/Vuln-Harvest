// 本文件是知识库之外的第一份"运行时材料"：被动收集要用的本地 CA。
//
// # 为什么必须自己签
//
// 客户端的 HTTPS 目标是给别人看的证书；要在中间读明文，只能由我们出示证书。两个选择：
// 让用户手工准备证书（他得会 openssl），或者我们生成一张并保存在数据目录里。后者是唯一
// 能让"点一下就能用"成立的方案。
//
// # 为什么密钥和证书落在文件里而不是每次启动重生成
//
// 每次重生成 = 每次启动都要用户重装一次根证书。用户装过一次之后，我们必须在下次启动时
// 认得出"这就是上次那张"，否则界面上"已安装"会永远显示未安装，而浏览器里躺着三张
// 同名证书。
//
// # 私钥是这台机器上最敏感的文件之一
//
// 拿到 `ca.key` 的人可以给任意域名签一张浏览器会信任的证书。页面上必须写清这一点（见
// 概览页模块卡片的提示），并且这里不做任何"为了方便而放宽权限"的事。
package collect

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// 文件名固定，不开放配置：用户不该在两个地方管理同一张 CA 的不同副本。
const (
	CACertFile = "ca.crt"
	CAKeyFile  = "ca.key"
	// CASubject 是"这张证书是我们发的"的唯一判据。卸载时只删 Subject 里带这个串的证书，
	// 绝不按"看起来像"来删。
	CASubjectCommonName = "Vuln-Harvest Local CA"
	CAOrganization      = "Vuln-Harvest"
)

// CAValidity 是 CA 的有效期。5 年：短于"一次长期项目"，长于"不想每季度重装一次"。
const CAValidity = 5 * 365 * 24 * time.Hour

// LeafValidity 是站点证书的有效期。短：一张被误信用的站点证书不该长期有效。
const LeafValidity = 30 * 24 * time.Hour

// maxLeafCache 是站点证书缓存的条目上限。一次渗透会经过几千个域名，无界缓存会变成内存泄漏；
// 清空重建的代价只是重新签一张（几毫秒）。
const maxLeafCache = 512

// CA 是一张本地根证书加它的私钥。
type CA struct {
	dir  string
	cert *x509.Certificate
	key  *rsa.PrivateKey
	pem  []byte

	mu    sync.Mutex
	leafs map[string]*tls.Certificate
}

// OpenCAExisting 只**加载**已有的 CA，不生成。GET 端点用它。
//
// 为什么必须有这个函数：`OpenCA` 会生成，而生成会在数据目录里留下一张能签任意域名的私钥。
// 一个从不开启被动收集的用户不该因为打开了概览页就凭空得到它（实测踩过：状态接口调了
// OpenCA，页面上第一次刷新就出现了 ca.key，而用户从没点过"开启"）。
//
// 返回 (nil, false, nil) 表示"还没有生成过"——那不是错误，是"还没做"。
func OpenCAExisting(dir string) (*CA, bool, error) {
	if dir == "" {
		return nil, false, nil
	}
	certPEM, certErr := os.ReadFile(filepath.Join(dir, CACertFile))
	keyPEM, keyErr := os.ReadFile(filepath.Join(dir, CAKeyFile))
	if errors.Is(certErr, os.ErrNotExist) && errors.Is(keyErr, os.ErrNotExist) {
		return nil, false, nil
	}
	if certErr != nil || keyErr != nil {
		return nil, false, fmt.Errorf("collect: CA is half present in %s: cert error %v, key error %v",
			dir, certErr, keyErr)
	}
	c, k, err := parseCA(certPEM, keyPEM)
	if err != nil {
		return nil, false, err
	}
	return &CA{dir: dir, cert: c, key: k, pem: certPEM, leafs: map[string]*tls.Certificate{}}, true, nil
}

// OpenCA 在 dir 下加载已有的 CA，没有就生成一张。
//
// created 报告这次是不是新建的：界面上"第一次开启"要提示用户去装证书，而"重启"不该再提示。
func OpenCA(dir string) (ca *CA, created bool, err error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, false, fmt.Errorf("collect: create CA directory: %w", err)
	}
	certPath := filepath.Join(dir, CACertFile)
	keyPath := filepath.Join(dir, CAKeyFile)

	certPEM, certErr := os.ReadFile(certPath)
	keyPEM, keyErr := os.ReadFile(keyPath)
	switch {
	case certErr == nil && keyErr == nil:
		c, k, err := parseCA(certPEM, keyPEM)
		if err != nil {
			// 文件在但读不懂：**不覆盖**。覆盖会静默作废用户已经装好的那张证书。
			return nil, false, err
		}
		return &CA{dir: dir, cert: c, key: k, pem: certPEM, leafs: map[string]*tls.Certificate{}}, false, nil
	case errors.Is(certErr, os.ErrNotExist) && errors.Is(keyErr, os.ErrNotExist):
		return generateCA(dir)
	default:
		// 只剩半个（证书在私钥没了，或反之）：仍然不覆盖，报清楚哪个缺了。
		// 静默重新生成会让"用户已经装过的证书"变成一张孤儿。
		return nil, false, fmt.Errorf("collect: CA is half present in %s: cert error %v, key error %v "+
			"(both files must exist; delete both to start over)", dir, certErr, keyErr)
	}
}

func generateCA(dir string) (*CA, bool, error) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return nil, false, fmt.Errorf("collect: generate CA key: %w", err)
	}
	serial, err := rand.Int(rand.Reader, big.NewInt(1<<62))
	if err != nil {
		return nil, false, fmt.Errorf("collect: CA serial: %w", err)
	}
	tpl := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName:   CASubjectCommonName,
			Organization: []string{CAOrganization},
		},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(CAValidity),
		IsCA:                  true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
		MaxPathLenZero:        true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		return nil, false, fmt.Errorf("collect: create CA certificate: %w", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, false, fmt.Errorf("collect: parse the CA certificate we just made: %w", err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)})

	// 先写私钥再写证书：顺序反过来的话，进程在两步之间被杀会留下"有证书没私钥"，
	// 而那正是 OpenCA 会拒绝加载的半个状态。
	if err := os.WriteFile(filepath.Join(dir, CAKeyFile), keyPEM, 0o600); err != nil {
		return nil, false, fmt.Errorf("collect: write CA key: %w", err)
	}
	if err := os.WriteFile(filepath.Join(dir, CACertFile), certPEM, 0o644); err != nil {
		return nil, false, fmt.Errorf("collect: write CA certificate: %w", err)
	}
	return &CA{dir: dir, cert: cert, key: key, pem: certPEM, leafs: map[string]*tls.Certificate{}}, true, nil
}

func parseCA(certPEM, keyPEM []byte) (*x509.Certificate, *rsa.PrivateKey, error) {
	cb, _ := pem.Decode(certPEM)
	if cb == nil || cb.Type != "CERTIFICATE" {
		return nil, nil, fmt.Errorf("collect: %s is not a PEM certificate", CACertFile)
	}
	cert, err := x509.ParseCertificate(cb.Bytes)
	if err != nil {
		return nil, nil, fmt.Errorf("collect: parse %s: %w", CACertFile, err)
	}
	kb, _ := pem.Decode(keyPEM)
	if kb == nil {
		return nil, nil, fmt.Errorf("collect: %s is not a PEM private key", CAKeyFile)
	}
	if kb.Type == "RSA PRIVATE KEY" {
		key, err := x509.ParsePKCS1PrivateKey(kb.Bytes)
		if err != nil {
			return nil, nil, fmt.Errorf("collect: parse %s: %w", CAKeyFile, err)
		}
		return cert, key, nil
	}
	// 手工换过证书的人可能留下 PKCS#8。认它，是为了不把一个合法文件判成坏文件。
	key, err := x509.ParsePKCS8PrivateKey(kb.Bytes)
	if err != nil {
		return nil, nil, fmt.Errorf("collect: parse %s (not PKCS#1 nor PKCS#8): %w", CAKeyFile, err)
	}
	rsaKey, ok := key.(*rsa.PrivateKey)
	if !ok {
		return nil, nil, fmt.Errorf("collect: %s holds a %T key, this build only signs with RSA", CAKeyFile, key)
	}
	return cert, rsaKey, nil
}

// Leaf 按主机名签发（或复用）一张站点证书。
//
// host 可以是域名或 IP 字面量：渗透目标里 IP 直连很常见，而给 IP 签 DNS SAN 的证书浏览器不收。
func (c *CA) Leaf(host string) (*tls.Certificate, error) {
	host = normalizeHost(host)
	if host == "" {
		return nil, fmt.Errorf("collect: cannot sign a certificate without a host name")
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if leaf, ok := c.leafs[host]; ok {
		return leaf, nil
	}
	if len(c.leafs) >= maxLeafCache {
		c.leafs = map[string]*tls.Certificate{}
	}
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return nil, fmt.Errorf("collect: generate key for %s: %w", host, err)
	}
	serial, err := rand.Int(rand.Reader, big.NewInt(1<<62))
	if err != nil {
		return nil, fmt.Errorf("collect: serial for %s: %w", host, err)
	}
	tpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: host},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(LeafValidity),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	if ip := net.ParseIP(host); ip != nil {
		tpl.IPAddresses = []net.IP{ip}
	} else {
		tpl.DNSNames = []string{host}
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, c.cert, &key.PublicKey, c.key)
	if err != nil {
		return nil, fmt.Errorf("collect: sign %s: %w", host, err)
	}
	leaf := &tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
	c.leafs[host] = leaf
	return leaf, nil
}

// CertPEM 是可以直接给用户下载/安装的那份证书。
func (c *CA) CertPEM() []byte {
	out := make([]byte, len(c.pem))
	copy(out, c.pem)
	return out
}

// CertPath 是证书在磁盘上的位置（页面上要告诉用户"它在哪"）。
func (c *CA) CertPath() string { return filepath.Join(c.dir, CACertFile) }

// Subject 是证书主体，卸载时用来精确匹配我们自己发的那张。
func (c *CA) Subject() string { return c.cert.Subject.String() }

// CommonName 单独给一份，便于界面显示。
func (c *CA) CommonName() string { return c.cert.Subject.CommonName }

// NotAfter 让界面能说"这张证书到哪天过期"。
func (c *CA) NotAfter() time.Time { return c.cert.NotAfter }

// FingerprintSHA1 是 Windows 证书存储用的指纹形式（大写十六进制，无分隔），
// 也是 certutil 的 -delstore 参数、注册表子键名。**不是**给人看的那个带空格的版本。
func (c *CA) FingerprintSHA1() string {
	sum := sha1.Sum(c.cert.Raw)
	return strings.ToUpper(hex.EncodeToString(sum[:]))
}

// normalizeHost 去掉端口、去掉 IPv6 的方括号、去掉结尾的点，并按 DNS 规则转小写。
func normalizeHost(host string) string {
	host = strings.TrimSpace(host)
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	host = strings.Trim(host, "[]")
	host = strings.TrimSuffix(host, ".")
	if ip := net.ParseIP(host); ip != nil {
		return ip.String()
	}
	return strings.ToLower(host)
}
