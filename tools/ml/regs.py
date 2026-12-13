import re
REG = {
"url": re.compile("\\b(?:http|https|ftp):\\/\\/[a-zA-Z0-9-._~:?#[\\]@!$&'()*+,;=]+"),
"ipv4_addr": re.compile("\\b(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\\.){3}(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\\b"),
"ipv6_addr": re.compile("\\b(?:[A-Fa-f0-9]{1,4}:){7}[A-Fa-f0-9]{1,4}\\b|\\b(?:[A-Fa-f0-9]{1,4}:){1,7}:\\b|\\b:[A-Fa-f0-9]{1,4}(?::[A-Fa-f0-9]{1,4}){1,6}\\b"),
"mac_addr": re.compile("\\b(?:[0-9A-Fa-f]{2}[:-]){5}(?:[0-9A-Fa-f]{2})\\b"),
"email_addr": re.compile("\\b(?:[0-9A-Fa-f]{2}[:-]){5}(?:[0-9A-Fa-f]{2})\\b"),
"btc_wallet": re.compile("[13][a-km-zA-HJ-NP-Z1-9]{25,34}"),
"file_path": re.compile("\\bC:/"), "dos_msg": re.compile("!This program "), "registry_key": re.compile("\\b(?:KHEY_|KHLM|HKCU)"),
"/dev/": re.compile("/dev/"), "/proc/": re.compile("/proc/"), "/bin/": re.compile("/bin/"), "/usr/": re.compile("/usr/"), "/tmp/": re.compile("/tmp/"),
"/URI": re.compile("/URI"), "/FlateDecode": re.compile("/FlateDecode"), "/EmbeddedFile": re.compile("/EmbeddedFile"),
"Invoke-Expression": re.compile("Invoke-Expression"), "Invoke-Command": re.compile("Invoke-Command"), "Start-process": re.compile("Start-process"),
"base64string": re.compile("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"), "crypt": re.compile("crypt"),
}
for k, p in {"html":"html","javascript":"javascript","<script":"<script",".click(":".click","onlick":"onclick","powershell":"powershell","get":"GET /","post":"POST /","http":"HTTP/","http://":"http://","https://":"https://","ftp":"ftp:","useragent":"User-Agent","cookie":"cookie","internet":"internet","download":"download","connect":"connect","base64":"base64","encode":"encode","decode":"decode","cache":"cache","certificate":"certificate","clipboard":"clipboard","command":"command","create":"create","debug":"debug","delete":"delete","desktop":"desktop","directory":"directory","disk":"disk","environment":"environment","enum":"enum","exit":"exit","file":"file","hostname":"hostname","install":"install","hidden":"hidden","keyboard":"keyboard","memory":"memory","module":"module","mutex":"mutex","password":"password","privilege":"privilege","process":"process","remote":"remote","resource":"resource","security":"security","service":"service","shell":"shell","snapshot":"snapshot","system":"system","thread":"thread","token":"token","wallet":"wallet","window":"window"}.items():
    REG[k] = re.compile(p, re.IGNORECASE)
