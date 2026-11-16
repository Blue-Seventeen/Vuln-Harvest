============== 数据库

======= 漏洞信息数据库（vulnerability_database.db）=> vulnerabilities

ID | 产品分类 | 产品名称 |  漏洞名 | 影响版本 | 威胁等级 | 漏洞类型 | POC | EXP | 漏洞标记 | 漏洞编号

ID | ProductCategory | ProductName | VulnerabilityName | AffectedVersions | SeverityLevel | VulnerabilityType | POC | EXP | VulnerabilityTag | 	VulnerabilityID 

=> ID（隐藏）=> 每个漏洞的唯一标记
	=> 系统自动创建的 ID 格式
	=>Hack3rX-2025-1

=> 产品分类（自定义）=> 中间件、操作系统、数据库、框架漏洞

=> 产品名（自定义） => Weblogic

=> 漏洞名（自定义） => 任意文件上传漏洞

=> 影响版本（选择）
	=> General => 通用的渗透测试思路
	=> 特定版本：V12.1.1
	=> 范围版本：V10.1 ~ V12.2
	=> xx 版本之前都受影响：（≤）V10.1

- AntSword <= V2.0.7.1 \[ & AntSword-Loader = V2.0.1 \]

=> 威胁等级（选择）
	=> Critical（严重）
	=> High（高危）
	=> Medium（中危）
	=> Low（低危）
	=> Info（信息） => 只是警告，并不影响安全的低级漏洞
	=> Unknown（待定）

=> 漏洞类型（支持搜索功能 => 自定义）
	=> 任意文件上传漏洞

=> POC（选择） => 代表该漏洞是否可以验证
	=> None => 系统内暂无该漏洞的验证程序
	=> Auto => 系统内置了可靠的 POC 可以直接进行扫描利用
	=> Report => 系统内置了复现报告，需要用户根据报告手动复现
	=> A&R  => 系统内置了复现报告，并且支持自动扫描利用

=> EXP（选择） => 代表漏洞可以利用
	=> None => 系统内暂无该漏洞的利用程序
	=> Auto => 系统内置了漏洞自动利用程序
	=> Report => 系统内置了复现报告，需要用户手动复现利用
	=> A&R  => 系统内置了复现报告，并且支持自动扫描利用

=> 漏洞标记（选择）
	=> 0day => 未发布补丁的漏洞
	=> nday => 已经发布补丁的漏洞

=> 漏洞编号（自定义 + 选择）=> 外部标准编号
	=> CVE-2018-2894
	=> CWE-79