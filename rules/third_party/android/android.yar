// Règles Android choisies dans YARA Forge (https://yarahq.github.io) par
// tools/mobile/build_android_rules.py, qui limite chaque règle aux fichiers Android. Licences : voir SOURCE.md.

rule TELEKOM_SECURITY_Android_Teabot : FILE
{
	meta:
		description = "matches on dumped, decrypted V/DEX files of Teabot"
		author = "Thomas Barabosch, Telekom Security"
		id = "9db701bf-be84-5236-97f7-67043cf3ea93"
		date = "2021-09-14"
		modified = "2021-09-14"
		reference = "https://github.com/telekom-security/malware_analysis/"
		source_url = "https://github.com/telekom-security/malware_analysis//blob/755efb66586f53fea34926f78a8d2054a8e8e74b/flubot/teabot.yar#L1-L23"
		license_url = "https://github.com/telekom-security/malware_analysis//blob/755efb66586f53fea34926f78a8d2054a8e8e74b/icedid/LICENSE"
		hash = "37be18494cd03ea70a1fdd6270cef6e3"
		logic_hash = "5aa7fdb191c36510c7698f3eae40c0b7f15c944b8f60113bbb4e40fc926579b8"
		score = 75
		quality = 45
		tags = "FILE"
		version = "20210819"

	strings:
		$dex = "dex"
		$vdex = "vdex"
		$s1 = "ERR 404: Unsupported device"
		$s2 = "Opening inject"
		$s3 = "Prevented samsung power off"
		$s4 = "com.huawei.appmarket"
		$s5 = "kill_bot"
		$s6 = "kloger:"
		$s7 = "logged_sms"
		$s8 = "xiaomi_autostart"

	condition:
		(uint32be(0) == 0x6465780a or uint16be(0) == 0x504b or uint32be(0) == 0x7f454c46 or uint16be(0) == 0x3082) and (
		($dex at 0 or $vdex at 0 ) and 6 of ( $s* )
		)
}

rule VOLEXITY_Apt_Malware_Apk_Badsolar_2Ndstage_Jun23 : EVILBAMBOO FILE
{
	meta:
		description = "Detect the BADSOLAR 2nd stage implant, usually a JAR file."
		author = "threatintel@volexity.com"
		id = "f22bbee1-7b7a-53e1-8706-6871a88b444d"
		date = "2023-06-07"
		modified = "2023-06-13"
		reference = "https://github.com/volexity/threat-intel"
		source_url = "https://github.com/volexity/threat-intel/blob/0cac0a16fff34618ee975e1dec0cf3c85741141d/2023/2023-09-22 EvilBamboo/indicators/rules.yar#L62-L87"
		license_url = "https://github.com/volexity/threat-intel/blob/0cac0a16fff34618ee975e1dec0cf3c85741141d/LICENSE.txt"
		hash = "8448f5cf984e9871966893f0604d9b6d70672c38ff1138a03377848b85a5fcaf"
		logic_hash = "b49b09098f51fb4d41da49c5dac3979338e4c7d2f530a78379b330511b1f2a82"
		score = 75
		quality = 80
		tags = "EVILBAMBOO, FILE, FILE"
		scan_context = "file"
		license = "See license at https://github.com/volexity/threat-intel/blob/main/LICENSE.txt"

	strings:
		$solar = "com.solarcs.executor"
		$s1 = "After take picture !"
		$s2 = "PhotoTaker"
		$s3 = "FileDownloadHandler"
		$s4 = "AdvancedSystemInfo"
		$s5 = "CallLogLister"
		$s6 = "SMSLister"

	condition:
		(uint32be(0) == 0x6465780a or uint16be(0) == 0x504b or uint32be(0) == 0x7f454c46 or uint16be(0) == 0x3082) and (
		uint16be( 0 ) == 0x504b and $solar and 4 of ( $s* )
		)
}

rule VOLEXITY_Apt_Malware_Apk_Badsolar_Loader_Jun23 : EVILBAMBOO FILE
{
	meta:
		description = "Detection of the the BADSOLAR android malware first stage loader."
		author = "threatintel@volexity.com"
		id = "57b6b0c0-1222-59dc-9ae7-32648709b328"
		date = "2023-05-25"
		modified = "2023-06-16"
		reference = "https://github.com/volexity/threat-intel"
		source_url = "https://github.com/volexity/threat-intel/blob/0cac0a16fff34618ee975e1dec0cf3c85741141d/2023/2023-09-22 EvilBamboo/indicators/rules.yar#L89-L116"
		license_url = "https://github.com/volexity/threat-intel/blob/0cac0a16fff34618ee975e1dec0cf3c85741141d/LICENSE.txt"
		hash = "f7132750db2a8ca8eb9e9e5a32377aa506395d02bacbb918f835041f5f035c4c"
		logic_hash = "20630b375c9c5f4688517460a6d5429aa52c1b7df03519c58b2f99c0432f650b"
		score = 75
		quality = 80
		tags = "EVILBAMBOO, FILE, FILE"
		scan_context = "file"
		license = "See license at https://github.com/volexity/threat-intel/blob/main/LICENSE.txt"

	strings:
		$s1 = "yhnrfv" ascii fullword
		$s2 = "efef0231e5c3b44a002b2628ebef3c4c"
		$s3 = "onDestroy: into"
		$s4 = "com.solarcs.executor.CommandHandler"
		$s5 = "!QAZ2wsx" ascii fullword
		$s6 = "onStartCommand: intent == null"

	condition:
		(uint32be(0) == 0x6465780a or uint16be(0) == 0x504b or uint32be(0) == 0x7f454c46 or uint16be(0) == 0x3082) and (
		( uint32be( 0 ) == 0x6465780a or uint16be( 0 ) == 0x504b ) and 2 of ( $s* )
		)
}

rule VOLEXITY_Apt_Malware_Apk_Badsignal_Jun23_B : EVILBAMBOO FILE
{
	meta:
		description = "Detect the BADSIGNAL Android malware."
		author = "threatintel@volexity.com"
		id = "801c7442-abd4-5ad2-b620-2a0c21d14051"
		date = "2023-06-08"
		modified = "2023-06-13"
		reference = "https://github.com/volexity/threat-intel"
		source_url = "https://github.com/volexity/threat-intel/blob/0cac0a16fff34618ee975e1dec0cf3c85741141d/2023/2023-09-22 EvilBamboo/indicators/rules.yar#L204-L228"
		license_url = "https://github.com/volexity/threat-intel/blob/0cac0a16fff34618ee975e1dec0cf3c85741141d/LICENSE.txt"
		hash = "549d726fe2b775cfdd1304c2d689dfd779731336a3143225dc3c095440f69ed0"
		logic_hash = "6023ba701ec35ec74523eaa69967281cf31d59c6f775b9d581de2823020f61b7"
		score = 75
		quality = 80
		tags = "EVILBAMBOO, FILE, FILE"
		scan_context = "file"
		license = "See license at https://github.com/volexity/threat-intel/blob/main/LICENSE.txt"

	strings:
		$api1 = "Location?imei="
		$api2 = "clientLogin?imei="
		$api3 = "QRCode?imei="

	condition:
		(uint32be(0) == 0x6465780a or uint16be(0) == 0x504b or uint32be(0) == 0x7f454c46 or uint16be(0) == 0x3082) and (
		( uint32be( 0 ) == 0x6465780a or uint16be( 0 ) == 0x504b ) and all of them
		)
}

rule VOLEXITY_Apt_Malware_Apk_Badsignal_Jun23_C : EVILBAMBOO FILE
{
	meta:
		description = "Detection of the android variant of the BADSIGNAL malware."
		author = "threatintel@volexity.com"
		id = "1fccee06-a28f-5831-a23b-7acd7f15db83"
		date = "2023-06-15"
		modified = "2023-06-15"
		reference = "https://github.com/volexity/threat-intel"
		source_url = "https://github.com/volexity/threat-intel/blob/0cac0a16fff34618ee975e1dec0cf3c85741141d/2023/2023-09-22 EvilBamboo/indicators/rules.yar#L160-L202"
		license_url = "https://github.com/volexity/threat-intel/blob/0cac0a16fff34618ee975e1dec0cf3c85741141d/LICENSE.txt"
		hash = "f0bf154d1e90491199b66ab95c1a4071669f3322c55f3643e36c20a9fb63eb56"
		logic_hash = "1274733a902855d81ecc3fc8a38f2c5babedeedb4bd6260e6cd17809ea67240b"
		score = 75
		quality = 80
		tags = "EVILBAMBOO, FILE, FILE"
		scan_context = "file"
		license = "See license at https://github.com/volexity/threat-intel/blob/main/LICENSE.txt"

	strings:
		$s1 = "clientlogin" fullword
		$s2 = "TibetOne" fullword
		$s3 = "Success,picture saved at" fullword
		$s4 = "Failed,please try again" fullword
		$s5 = ":4432"
		$s6 = "DeviceInfo" fullword
		$s7 = "com.holy.tibetone"
		$info1 = "imeiinfo" fullword
		$info2 = "raimei" fullword
		$info3 = "imei" fullword
		$info4 = "latitude" fullword
		$info5 = "longitude" fullword
		$info6 = "altitude" fullword
		$info7 = "wifiinfo" fullword
		$info8 = "dns1" fullword
		$info9 = "dns2" fullword
		$info10 = "wifi not open " fullword
		$info11 = "bssid" fullword
		$info12 = "CHINA MOBILE" fullword

	condition:
		(uint32be(0) == 0x6465780a or uint16be(0) == 0x504b or uint32be(0) == 0x7f454c46 or uint16be(0) == 0x3082) and (
		( uint32be( 0 ) == 0x6465780a or uint16be( 0 ) == 0x504b ) and 3 of ( $s* ) and 6 of ( $info* )
		)
}

rule VOLEXITY_Apt_Malware_Apk_Badsignal_Jun23_D : EVILBAMBOO FILE
{
	meta:
		description = "Detect three BADSIGNAL variants."
		author = "threatintel@volexity.com"
		id = "938acdae-4fd3-5e35-98e0-ccc83f66a8b5"
		date = "2023-06-16"
		modified = "2023-06-16"
		reference = "https://github.com/volexity/threat-intel"
		source_url = "https://github.com/volexity/threat-intel/blob/0cac0a16fff34618ee975e1dec0cf3c85741141d/2023/2023-09-22 EvilBamboo/indicators/rules.yar#L118-L158"
		license_url = "https://github.com/volexity/threat-intel/blob/0cac0a16fff34618ee975e1dec0cf3c85741141d/LICENSE.txt"
		hash = "daf3d2cb6f1bbb7c8d1cfb5fc0db23afc304a622ebb24aa940228be691bcda2d"
		hash = "549d726fe2b775cfdd1304c2d689dfd779731336a3143225dc3c095440f69ed0"
		hash = "0fea799ce00c7d6f26ccb52a2ecbe6b9605cfb9910f2a309a841caedf3b102d7"
		logic_hash = "3bfa0ff9197a4869193aa36c5295c6dfb7e3b7efeb738dedb9c20f2e91bb0553"
		score = 75
		quality = 80
		tags = "EVILBAMBOO, FILE, FILE"
		scan_context = "file"
		license = "See license at https://github.com/volexity/threat-intel/blob/main/LICENSE.txt"

	strings:
		$api1 = "/api/clientlogin" nocase
		$api2 = "/api/proxy" nocase
		$api3 = "/api/values" nocase
		$api4 = "/api/uploadfile?imei=" nocase
		$json1 = "ramimei" fullword
		$json2 = "operator" fullword
		$extra1 = "Timezon id:"
		$extra2 = "cat /sys/class/net/"
		$operator1 = "CHINA MOBILE"
		$operator2 = "China Unicom"
		$operator3 = "China Telecom"

	condition:
		(uint32be(0) == 0x6465780a or uint16be(0) == 0x504b or uint32be(0) == 0x7f454c46 or uint16be(0) == 0x3082) and (
		( uint32be( 0 ) == 0x6465780a or uint16be( 0 ) == 0x504b ) and any of ( $api* ) and any of ( $extra* ) and all of ( $operator* ) and all of ( $json* )
		)
}

rule VOLEXITY_Apt_Malware_Apk_Badbazaar_Common_Certificate : EVILBAMBOO FILE
{
	meta:
		description = "Detection of the common.cer file used for a large BADBAZAAR malware cluster for its certificate pinning for the C2 communication."
		author = "threatintel@volexity.com"
		id = "5a033770-7ad3-5c79-90ac-b1e3fff6b5f0"
		date = "2023-06-01"
		modified = "2023-06-13"
		reference = "https://github.com/volexity/threat-intel"
		source_url = "https://github.com/volexity/threat-intel/blob/0cac0a16fff34618ee975e1dec0cf3c85741141d/2023/2023-09-22 EvilBamboo/indicators/rules.yar#L230-L255"
		license_url = "https://github.com/volexity/threat-intel/blob/0cac0a16fff34618ee975e1dec0cf3c85741141d/LICENSE.txt"
		hash = "6aefc2b33e23f6e3c96de51d07f7123bd23ff951d67849a9bd32d446e76fb405"
		logic_hash = "861d4e1c40847c6ade04eddb047370d645afea6d5c16d55155fa58a16111c39e"
		score = 75
		quality = 80
		tags = "EVILBAMBOO, FILE"
		scan_context = "file"
		license = "See license at https://github.com/volexity/threat-intel/blob/main/LICENSE.txt"

	strings:
		$b1 = {30 82 03 61 30 82 02 49 a0 03 02 01 02 02 04 2b 6e df 67 30 0d 06 09 2a 86 48 86 f7 0d 01 01 0b}
		$s1 = "california1"
		$s2 = "los1"
		$s3 = "tech1"
		$s4 = "common1"
		$s5 = "common0"
		$s6 = "220401234506Z"
		$s7 = "470326234506Z0a1"

	condition:
		(uint32be(0) == 0x6465780a or uint16be(0) == 0x504b or uint32be(0) == 0x7f454c46 or uint16be(0) == 0x3082) and (
		$b1 at 0 or all of ( $s* )
		)
}

rule VOLEXITY_Apt_Malware_Apk_Badbazaar_Stage2_Implant_May23 : EVILBAMBOO FILE
{
	meta:
		description = "Detection of the second stage capability of the BadBazaar android malware that has the main malicious capabilities. Will gather various info about the user/phone and routinely send this to the C2."
		author = "threatintel@volexity.com"
		id = "1f97c610-773f-5385-935a-445cb9192157"
		date = "2023-05-25"
		modified = "2023-08-30"
		reference = "https://github.com/volexity/threat-intel"
		source_url = "https://github.com/volexity/threat-intel/blob/0cac0a16fff34618ee975e1dec0cf3c85741141d/2023/2023-09-22 EvilBamboo/indicators/rules.yar#L257-L285"
		license_url = "https://github.com/volexity/threat-intel/blob/0cac0a16fff34618ee975e1dec0cf3c85741141d/LICENSE.txt"
		hash = "bf5f7fbf42236e89bcf663d2822d54bee89abaf3f247a54f371bf156e0e03629"
		logic_hash = "2186369298ebfa0b892ecb14ebacc93c6d14c9c35012e8e6cdff077634cf3773"
		score = 75
		quality = 80
		tags = "EVILBAMBOO, FILE"
		scan_context = "file"
		license = "See license at https://github.com/volexity/threat-intel/blob/main/LICENSE.txt"

	strings:
		$c1 = "%{\"command\":\"%s\",\"path\":\"%s\",\"files\":["
		$c2 = "{\"name\":\"%s\",\"dirs\":\"%d\",\"files\":\"%d\",\"isfolder\":\"%d\",\"path\":\"%s\"},"
		$s1 = "Timezon id:"
		$s2 = "China Telecom"
		$s3 = "China Unicom"
		$s4 = "ConfigPipe"
		$s5 = "ForwordTo"
		$s6 = "can't get camera content"
		$s7 = "cat /sys/class/net/wlan0/address"
		$s8 = "_preferences_light"
		$s9 = "registration_jid"

	condition:
		(uint32be(0) == 0x6465780a or uint16be(0) == 0x504b or uint32be(0) == 0x7f454c46 or uint16be(0) == 0x3082) and (
		1 of ( $c* ) or 5 of ( $s* )
		)
}

rule VOLEXITY_Apt_Malware_Apk_Badbazaar_Loader_Updater_May23 : EVILBAMBOO FILE
{
	meta:
		description = "Detection of BadBazaar android malware that will attempt to download and execute a JAR from the C2. This rule is looking for the updater functionality contained in newer variants of the malware."
		author = "threatintel@volexity.com"
		id = "5d0a7d8f-db59-5815-821e-c8686089f482"
		date = "2023-05-25"
		modified = "2023-06-13"
		reference = "https://github.com/volexity/threat-intel"
		source_url = "https://github.com/volexity/threat-intel/blob/0cac0a16fff34618ee975e1dec0cf3c85741141d/2023/2023-09-22 EvilBamboo/indicators/rules.yar#L287-L319"
		license_url = "https://github.com/volexity/threat-intel/blob/0cac0a16fff34618ee975e1dec0cf3c85741141d/LICENSE.txt"
		hash = "fa9154eaa3df4ff4464b21c45362fd1c7fb5e68108ab350c05f2ca9f60263988"
		logic_hash = "1d68beb0c99001df99911561dcd039c4c1766bf2558db4c3d0c0749e31310e7c"
		score = 75
		quality = 80
		tags = "EVILBAMBOO, FILE, FILE"
		scan_context = "file"
		license = "See license at https://github.com/volexity/threat-intel/blob/main/LICENSE.txt"

	strings:
		$w1 = "whoscaller.net"
		$w2 = "Whsocall Update"
		$s1 = "file is==>"
		$s2 = "new version is downloading"
		$s3 = "android.intent.action.DOWNLOAD_COMPLETE"
		$s4 = "re_version"

	condition:
		(uint32be(0) == 0x6465780a or uint16be(0) == 0x504b or uint32be(0) == 0x7f454c46 or uint16be(0) == 0x3082) and (
		( uint32be( 0 ) == 0x6465780a or uint16be( 0 ) == 0x504b ) and ( 1 of ( $w* ) or all of ( $s* ) )
		)
}

rule VOLEXITY_Apt_Malware_Apk_Badbazaar_Loader_May23_A : EVILBAMBOO FILE
{
	meta:
		description = "Detection of BadBazaar android malware that will attempt to download and execute a JAR from the C2."
		author = "threatintel@volexity.com"
		id = "443e5763-08ef-54f9-b22c-3ab4f0900500"
		date = "2023-05-25"
		modified = "2023-06-13"
		reference = "https://github.com/volexity/threat-intel"
		source_url = "https://github.com/volexity/threat-intel/blob/0cac0a16fff34618ee975e1dec0cf3c85741141d/2023/2023-09-22 EvilBamboo/indicators/rules.yar#L320-L353"
		license_url = "https://github.com/volexity/threat-intel/blob/0cac0a16fff34618ee975e1dec0cf3c85741141d/LICENSE.txt"
		hash = "c5e8476fc6938a36438a433b48e80213e2251b1d4b20a9469912d628a86198b3"
		logic_hash = "a0ae16ae0dcacf839bd43fe9179a5908cb7ef7f3316f85886fc58d02e3364e82"
		score = 75
		quality = 80
		tags = "EVILBAMBOO, FILE, FILE"
		scan_context = "file"
		license = "See license at https://github.com/volexity/threat-intel/blob/main/LICENSE.txt"

	strings:
		$c1 = "common.jar"
		$c2 = "^common[a-zA-Z0-9_]*\\.jar"
		$c3 = "common.cer"
		$s1 = "com.whatsapp.common.Community"
		$s2 = "ConfigPipe"
		$s3 = "ForwordTo"
		$s4 = "expected non-empty set of trusted certificates"
		$s5 = "Unexpected default trust managers:"
		$s6 = "DT3d2hvLmdvbGRwbHVzYXBwLm5ldA=="
		$s7 = "DT3Z2dsLndob3NjYWxsZXIubmV0"

	condition:
		(uint32be(0) == 0x6465780a or uint16be(0) == 0x504b or uint32be(0) == 0x7f454c46 or uint16be(0) == 0x3082) and (
		( uint32be( 0 ) == 0x6465780a or uint16be( 0 ) == 0x504b ) and 2 of ( $c* ) and 3 of ( $s* )
		)
}

rule VOLEXITY_Apt_Malware_Apk_Badbazaar_Variant2 : EVILBAMBOO FILE
{
	meta:
		description = "Strings based detection for APK malware 'BadBazaar' stage one downloader, variant two - based on metasploit stager code."
		author = "threatintel@volexity.com"
		id = "e0109106-52b5-5d4b-b41b-c9e63d49f8f7"
		date = "2022-11-29"
		modified = "2023-06-13"
		reference = "https://www.lookout.com/blog/uyghur-surveillance-campaign-badbazaar-moonshine"
		source_url = "https://github.com/volexity/threat-intel/blob/0cac0a16fff34618ee975e1dec0cf3c85741141d/2023/2023-09-22 EvilBamboo/indicators/rules.yar#L355-L406"
		license_url = "https://github.com/volexity/threat-intel/blob/0cac0a16fff34618ee975e1dec0cf3c85741141d/LICENSE.txt"
		hash = "28560642fe99b3e611510f5559a12eb41112f3e2b3005432f7343cb79ff47a34"
		logic_hash = "361e436437fa3bc118cc59f0f4b651f7d052facbd06c0db6be699bbf82a05820"
		score = 75
		quality = 78
		tags = "EVILBAMBOO, FILE, FILE"
		scan_context = "file"
		license = "See license at https://github.com/volexity/threat-intel/blob/main/LICENSE.txt"

	strings:
		$f1 = "copyDexFile"
		$f2 = "GetDexpath"
		$f3 = "acquireWakeLock"
		$f4 = "DexClassLoader"
		$f5 = "readAndRunStage"
		$f6 = "runStagefromTCP"
		$f7 = "initHttpsCertificates"
		$f8 = "startAsync"
		$f9 = "diagnosticshelper"
		$f10 = "ShellService"
		$f11 = "AlarmReceiver"
		$s1 = "com.whatsapp.common.Community"
		$s2 = "ConfigPipe"
		$s3 = "ForwordTo"
		$s4 = "android.intent.action.BOOT_COMPLETED"
		$s5 = "android.intent.action.USER_PRESENT"
		$s6 = "android.intent.action.SCREEN_ON"
		$s7 = "HandleMessage"
		$s8 = "ModifyConfig"
		$s9 = "address"
		$s10 = "port1"
		$s11 = "port2"

	condition:
		(uint32be(0) == 0x6465780a or uint16be(0) == 0x504b or uint32be(0) == 0x7f454c46 or uint16be(0) == 0x3082) and (
		( uint32be( 0 ) == 0x6465780a or uint16be( 0 ) == 0x504b ) and 6 of ( $f* ) and any of ( $s* )
		)
}

rule WITHSECURELABS_Fallspy
{
	meta:
		description = "Detects FallSpy Android malware"
		author = "WithSecure"
		id = "8d0823be-3a64-5e2d-995c-0b2fccf77a98"
		date = "2026-05-28"
		modified = "2026-05-28"
		reference = "https://github.com/WithSecureLabs/iocs"
		source_url = "https://github.com/WithSecureLabs/iocs/blob/1a8384468dd292c6d2c5114c32e42dc0da1f5ae1/GREYVIBE/greyvibe.yara#L121-L139"
		license_url = "https://github.com/WithSecureLabs/iocs/blob/1a8384468dd292c6d2c5114c32e42dc0da1f5ae1/LICENSE"
		logic_hash = "29575182e5399930764cdc33d1a62d020618ad630a01d4f503a38a241069fe4d"
		score = 75
		quality = 75
		tags = ""

	strings:
		$a = "DataCollectorWork" fullword
		$b = "UpdateChecker" fullword
		$c = "/check_update?version="
		$e = "&call_logs=" fullword
		$f = "&sim_numbers=" fullword
		$g = "&wifi_ssid=" fullword
		$h = "Public IP: " fullword
		$i = "uploaded_hashes" fullword
		$n = "Android ID: " fullword
		$o = "Call Logs: " fullword

	condition:
		(uint32be(0) == 0x6465780a or uint16be(0) == 0x504b or uint32be(0) == 0x7f454c46 or uint16be(0) == 0x3082) and (
		4 of them
		)
}

rule SEKOIA_Trojan_Android_Cerberus : FILE
{
	meta:
		description = "Detect samples of the Android banking trojan Cerberus, or its family"
		author = "Sekoia.io"
		id = "3ea398bd-a80c-40f4-ad52-73b528add4ad"
		date = "2022-01-24"
		modified = "2024-12-19"
		reference = "https://github.com/SEKOIA-IO/Community"
		source_url = "https://github.com/SEKOIA-IO/Community/blob/890f65b1af4a23657d1af844b4eaa8422c39f258/yara_rules/trojan_android_cerberus.yar#L1-L26"
		license_url = "https://github.com/SEKOIA-IO/Community/blob/890f65b1af4a23657d1af844b4eaa8422c39f258/LICENSE.md"
		logic_hash = "18109733d15c994015646e786a7c6177a1209200fd4c80042db3d48c97c02030"
		score = 75
		quality = 80
		tags = "FILE"
		version = "1.0"
		classification = "TLP:CLEAR"

	strings:
		$str0 = "assets/neurax.txt"
		$str1 = "assets/Card_UpPotency_UI.json"
		$str2 = "assets/Card_SignetFoster_UI.json"
		$str3 = "assets/Gene_EmpathyTrainer.png"
		$bin0 = "assets/180417.bin"
		$bin1 = "assets/180513.bin"
		$bin2 = "assets/180527.bin"
		$bin3 = "assets/180528.bin"

	condition:
		(uint32be(0) == 0x6465780a or uint16be(0) == 0x504b or uint32be(0) == 0x7f454c46 or uint16be(0) == 0x3082) and (
		uint32be( 0 ) == 0x504B0304 and filesize > 1MB and filesize < 4MB and 3 of ( $str* ) and 3 of ( $bin* )
		)
}

rule SEKOIA_Trojan_Android_Xenomorph : FILE
{
	meta:
		description = "Detect samples of the Android banking trojan Xenomorph"
		author = "Sekoia.io"
		id = "ec65ca1b-e71f-4772-8be0-2a2b6a690987"
		date = "2022-02-25"
		modified = "2024-12-19"
		reference = "https://github.com/SEKOIA-IO/Community"
		source_url = "https://github.com/SEKOIA-IO/Community/blob/890f65b1af4a23657d1af844b4eaa8422c39f258/yara_rules/trojan_android_xenomorph.yar#L1-L20"
		license_url = "https://github.com/SEKOIA-IO/Community/blob/890f65b1af4a23657d1af844b4eaa8422c39f258/LICENSE.md"
		logic_hash = "d44e5742449cd9c19b50ab23f452378d5627e19140554d12086994d820df9c64"
		score = 75
		quality = 80
		tags = "FILE"
		version = "1.0"
		classification = "TLP:CLEAR"

	strings:
		$ass0 = "assets/shadows/knife_shadow_"
		$ass1 = "assets/knife_"
		$ass2 = "okhttp3"

	condition:
		(uint32be(0) == 0x6465780a or uint16be(0) == 0x504b or uint32be(0) == 0x7f454c46 or uint16be(0) == 0x3082) and (
		uint32be( 0 ) == 0x504B0304 and filesize > 1MB and filesize < 4MB and #ass0 > 10 and #ass1 > 10 and $ass2
		)
}

rule SEKOIA_Spyware_And_Bahamut
{
	meta:
		description = "Detect Bahamut's spyware based on common information gathering function names"
		author = "Sekoia.io"
		id = "d416997e-baf1-412c-bf39-905a6e19b65e"
		date = "2022-11-23"
		modified = "2024-12-19"
		reference = "https://www.welivesecurity.com/2022/11/23/bahamut-cybermercenary-group-targets-android-users-fake-vpn-apps/"
		source_url = "https://github.com/SEKOIA-IO/Community/blob/890f65b1af4a23657d1af844b4eaa8422c39f258/yara_rules/spyware_and_bahamut.yar#L1-L20"
		license_url = "https://github.com/SEKOIA-IO/Community/blob/890f65b1af4a23657d1af844b4eaa8422c39f258/LICENSE.md"
		hash = "c51dc2132c830c560aaeae4bf48e5f0d28c84b36d27840b5c2ba170d87f4afa5"
		hash = "d7e2cf642b236dba9ba0cbe5a9dc28baf22477973d5ce163e21ec40f5f26e078"
		logic_hash = "5f44c938fed9b32eaf183be979a67e0c7fde409e72875359105ad7ffb393893d"
		score = 75
		quality = 80
		tags = ""
		version = "1.0"
		classification = "TLP:CLEAR"

	strings:
		$ = "FbDao"
		$ = "SignalDao"
		$ = "conionDao"

	condition:
		(uint32be(0) == 0x6465780a or uint16be(0) == 0x504b or uint32be(0) == 0x7f454c46 or uint16be(0) == 0x3082) and (
		all of them
		)
}

rule SEKOIA_Spyware_And_Fastfire : FILE
{
	meta:
		description = "Detect the FastFire malware"
		author = "Sekoia.io"
		id = "93c0ffd5-faa5-4ead-8848-1c44b459dc29"
		date = "2022-11-03"
		modified = "2024-12-19"
		reference = "https://github.com/SEKOIA-IO/Community"
		source_url = "https://github.com/SEKOIA-IO/Community/blob/890f65b1af4a23657d1af844b4eaa8422c39f258/yara_rules/spyware_and_fastfire.yar#L1-L23"
		license_url = "https://github.com/SEKOIA-IO/Community/blob/890f65b1af4a23657d1af844b4eaa8422c39f258/LICENSE.md"
		logic_hash = "2600fc0a8fc6279936decf80256be1fc8cb581a59ef6646fe48b5885e104365e"
		score = 75
		quality = 80
		tags = "FILE"
		version = "1.0"
		classification = "TLP:CLEAR"

	strings:
		$funct1 = {22 00 87 18 70 20 f3 ae 40 00 6e 10 f4 ae 00 00 0c 04 1f 04 16 19 13 00 28 23 6e 20 e3 ae 04 00 12 10 6e 20 e5 ae 04 00 1a 00 25 19 6e 20 ea ae 04 00 28 05 0d 00 6e 10 ef ae 00 00 6e 10 da ae 04 00 6e 10 e1 ae 04 00 0a 00 13 01 c8 00 32 10 20 00 1c 00 ea 17 6e 10 73 ad 00 00 0c 00 22 01 60 18 70 10 5d ae 01 00 1a 02 ff 50 6e 20 69 ae 21 00 6e 10 e1 ae 04 00 0a 04 6e 20 64 ae 41 00 6e 10 72 ae 01 00 0c 04 71 20 1d 09 40 00}
		$funct2 = {22 00 77 00 1a 01 88 56 70 20 f1 02 10 00 15 01 00 10 6e 20 f4 02 10 00 1a 01 80 8d 6e 20 32 ae 13 00 0a 01 38 01 0b 00 1a 01 25 76 71 10 b3 06 01 00 0c 01 6e 20 22 03 10 00 1a 01 56 61 6e 20 32 ae 13 00 0a 01 38 01 0b 00 1a 01 23 76 71 10 b3 06 01 00 0c 01 6e 20 22 03 10 00 1a 01 55 66 6e 20 32 ae 13 00 0a 03 38 03 0b 00 1a 03 24 76 71 10 b3 06 03 00 0c 03 6e 20 22 03 30 00 13 03 64 00 15 01 00 08 71 40 07 02 32 10 0c 03 11 03}
		$s0 = "TokenResult{token="
		$s1 = "[-] Send Resp Code ="
		$s2 = "/report_token/report_token.php?token="
		$s3 = "naver"
		$s4 = "daum"
		$s5 = "facebook"

	condition:
		(uint32be(0) == 0x6465780a or uint16be(0) == 0x504b or uint32be(0) == 0x7f454c46 or uint16be(0) == 0x3082) and (
		uint32be( 0 ) == 0x6465780A and ( 1 of ( $funct* ) or all of ( $s* ) )
		)
}

rule SEKOIA_Spyware_And_Strongpity_Mobile_Backdoor : FILE
{
	meta:
		description = "Detect the mobile backdoor using the name used in the certificate"
		author = "Sekoia.io"
		id = "58ceb85b-d94f-47b2-86e4-59bd41f4fea8"
		date = "2023-01-16"
		modified = "2024-12-19"
		reference = "https://github.com/SEKOIA-IO/Community"
		source_url = "https://github.com/SEKOIA-IO/Community/blob/890f65b1af4a23657d1af844b4eaa8422c39f258/yara_rules/spyware_and_strongpity_mobile_backdoor.yar#L1-L15"
		license_url = "https://github.com/SEKOIA-IO/Community/blob/890f65b1af4a23657d1af844b4eaa8422c39f258/LICENSE.md"
		logic_hash = "9005fe938433223f32642f6bbf7c4c58f0b927a006e283c8b12f79103ec02cfc"
		score = 75
		quality = 80
		tags = "FILE"
		version = "1.0"
		classification = "TLP:CLEAR"

	strings:
		$s1 = "Elizabeth Mckinsen0"

	condition:
		(uint32be(0) == 0x6465780a or uint16be(0) == 0x504b or uint32be(0) == 0x7f454c46 or uint16be(0) == 0x3082) and (
		all of them and filesize > 2MB
		)
}

rule SEKOIA_Apt_Spynote_Android_Dex_Strings : FILE
{
	meta:
		description = "Detects Android SpyNote DEX file"
		author = "Sekoia.io"
		id = "87fb8b7a-bfac-4003-b618-50b4a7863928"
		date = "2022-08-22"
		modified = "2024-12-19"
		reference = "https://github.com/SEKOIA-IO/Community"
		source_url = "https://github.com/SEKOIA-IO/Community/blob/890f65b1af4a23657d1af844b4eaa8422c39f258/yara_rules/apt_spynote_android_dex_strings.yar#L1-L20"
		license_url = "https://github.com/SEKOIA-IO/Community/blob/890f65b1af4a23657d1af844b4eaa8422c39f258/LICENSE.md"
		logic_hash = "474617628afe110d9e7ea2acef57c5e560139b57aa7e497bf9e111af239e9588"
		score = 75
		quality = 80
		tags = "FILE"
		version = "1.0"
		classification = "TLP:CLEAR"

	strings:
		$ = "is not file found"
		$ = "Can not access"
		$ = "PANG !!"
		$ = "On Start!!"

	condition:
		(uint32be(0) == 0x6465780a or uint16be(0) == 0x504b or uint32be(0) == 0x7f454c46 or uint16be(0) == 0x3082) and (
		uint32be( 0 ) == 0x6465780A and filesize < 1MB and all of them
		)
}

rule SEKOIA_Apt_Yemen_Apk_Guardzoo : FILE
{
	meta:
		description = "Detects Dex files containing GuardZoo strings."
		author = "Sekoia.io"
		id = "f4004e7c-2904-46ea-a3e6-2bdd3e704fea"
		date = "2024-08-09"
		modified = "2024-12-19"
		reference = "https://github.com/SEKOIA-IO/Community"
		source_url = "https://github.com/SEKOIA-IO/Community/blob/890f65b1af4a23657d1af844b4eaa8422c39f258/yara_rules/apt_yemen_apk_guardzoo.yar#L1-L40"
		license_url = "https://github.com/SEKOIA-IO/Community/blob/890f65b1af4a23657d1af844b4eaa8422c39f258/LICENSE.md"
		hash = "3afad114c68489e2d294720339baf570"
		hash = "c59d0f5c8d00485199f147b96c5abca0"
		hash = "75c58948725133160085dc1cfdf602ec"
		hash = "d76a39ee85263900f7e6eaacb804f5e2"
		hash = "51356c95dfe1221c0f4ca2475bc787f8"
		hash = "1d0dd8201c051d9c8d2c945c8b31a48c"
		hash = "b7b6be5e8eec44dd13e1df1f3908fcf0"
		hash = "229984f004578a8fa643afb881d81e8c"
		hash = "f3f1ccb3912c49a0a6ea710a0bd856de"
		hash = "a3f8365bfa5f8185e8c7eba8efc63165"
		hash = "7392deaf81ddf50b8a6f2179538f7e81"
		hash = "c40d56e1586f9fa382c688d624d25525"
		hash = "629fb04b91c4db4ea282440e20317dab"
		hash = "bcebc41628196f8bd119f72e1e8eb47c"
		hash = "f1cfdc9e91c3a20563246cf366b94f10"
		hash = "a75ffb11adbace40a7c59128adba43ad"
		logic_hash = "7d98aefa4c2ee7316e0ff47a67d9f19913852d1a451ef38ccb77709394e4ba73"
		score = 75
		quality = 80
		tags = "FILE"
		version = "1.0"
		classification = "TLP:CLEAR"

	strings:
		$classes_1 = "GuardZoo.java"
		$classes_2 = "com/animals"
		$path_1 = "&Password="
		$path_2 = "&Coordinates="
		$path_3 = "&Data="
		$path_4 = "&Device="
		$path_5 = "&ISPICTURE="
		$path_6 = "&Phone_Number="
		$path_7 = "&Provider="

	condition:
		(uint32be(0) == 0x6465780a or uint16be(0) == 0x504b or uint32be(0) == 0x7f454c46 or uint16be(0) == 0x3082) and (
		uint32be( 0 ) == 0x6465780a and filesize < 10MB and ( ( any of ( $classes_* ) ) and ( 3 of ( $path_* ) ) )
		)
}

rule SEKOIA_Backdoor_Xploitspy_Strings : FILE
{
	meta:
		description = "Detects XploitSPY DEX file"
		author = "Sekoia.io"
		id = "0aa86c2e-dba6-4ef4-a47e-f1b43e04f1f3"
		date = "2022-08-24"
		modified = "2024-12-19"
		reference = "https://github.com/SEKOIA-IO/Community"
		source_url = "https://github.com/SEKOIA-IO/Community/blob/890f65b1af4a23657d1af844b4eaa8422c39f258/yara_rules/backdoor_xploitspy_strings.yar#L1-L28"
		license_url = "https://github.com/SEKOIA-IO/Community/blob/890f65b1af4a23657d1af844b4eaa8422c39f258/LICENSE.md"
		logic_hash = "eabb1dbeaa8aefc33beb7fb158bbd8ad2c5b848d34c99473704da36a6dc461aa"
		score = 75
		quality = 80
		tags = "FILE"
		version = "1.0"
		classification = "TLP:CLEAR"

	strings:
		$ = { 04 30 78 43 42 00 }
		$ = { 04 30 78 43 4C 00 }
		$ = { 04 30 78 43 4F 00 }
		$ = { 04 30 78 46 49 00 }
		$ = { 04 30 78 47 50 00 }
		$ = { 04 30 78 49 4E 00 }
		$ = { 04 30 78 4C 4F 00 }
		$ = { 04 30 78 4D 49 00 }
		$ = { 04 30 78 4E 4F 00 }
		$ = { 04 30 78 50 4D 00 }
		$ = { 04 30 78 53 4D 00 }
		$ = { 04 30 78 57 49 00 }

	condition:
		(uint32be(0) == 0x6465780a or uint16be(0) == 0x504b or uint32be(0) == 0x7f454c46 or uint16be(0) == 0x3082) and (
		uint32be( 0 ) == 0x6465780A and filesize < 1MB and 10 of them
		)
}

rule SEKOIA_Guerrilla_Lemongroup : FILE
{
	meta:
		description = "No description has been set in the source file - SEKOIA"
		author = "Sekoia.io"
		id = "df635b5a-a19a-48ab-9a3a-9723e265c71d"
		date = "2023-05-23"
		modified = "2024-12-19"
		reference = "https://github.com/SEKOIA-IO/Community"
		source_url = "https://github.com/SEKOIA-IO/Community/blob/890f65b1af4a23657d1af844b4eaa8422c39f258/yara_rules/guerrilla_lemongroup.yar#L1-L28"
		license_url = "https://github.com/SEKOIA-IO/Community/blob/890f65b1af4a23657d1af844b4eaa8422c39f258/LICENSE.md"
		logic_hash = "b644cb537a42217f2549f37bfe07ae0b7ba39fc248ab3d5fd870384c7684683b"
		score = 75
		quality = 80
		tags = "FILE"
		version = "1.0"
		classification = "TLP:CLEAR"

	strings:
		$dex = { 64 65 78 0A 30 33 ?? 00 }
		$odex = { 64 65 79 0A 30 33 ?? 00 }
		$s2 = "data response code===" ascii
		$s3 = "httpCon:" ascii
		$s4 = "processName :" ascii
		$s5 = "startListTasks......" ascii
		$s6 = "url==" ascii
		$s7 = "java core run ZYGOTE_PROCESS" ascii
		$api1 = "/api.php" ascii
		$api2 = "/event.php" ascii
		$api3 = "/apiRS.php" ascii

	condition:
		(uint32be(0) == 0x6465780a or uint16be(0) == 0x504b or uint32be(0) == 0x7f454c46 or uint16be(0) == 0x3082) and (
		($dex at 0 or $odex at 0 ) and filesize > 100KB and filesize < 5MB and 5 of ( $s* ) and 1 of ( $api* )
		)
}
