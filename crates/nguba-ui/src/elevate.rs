//! Fonctions propres à Windows : état du service et lancement d'un outil
//! avec les droits administrateur (fenêtre UAC).

#[cfg(windows)]
pub fn service_state() -> String {
    use windows_service::service::{ServiceAccess, ServiceState};
    use windows_service::service_manager::{ServiceManager, ServiceManagerAccess};
    let Ok(m) = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT) else {
        return "unknown".into();
    };
    let Ok(svc) = m.open_service("Nguba", ServiceAccess::QUERY_STATUS) else {
        return "not_installed".into();
    };
    match svc.query_status().map(|s| s.current_state) {
        Ok(ServiceState::Running) => "running",
        Ok(ServiceState::Stopped) => "stopped",
        Ok(ServiceState::StartPending) => "starting",
        Ok(ServiceState::StopPending) => "stopping",
        _ => "unknown",
    }
    .into()
}

#[cfg(not(windows))]
pub fn service_state() -> String {
    "not_installed".into()
}

/// Lance `tool` (situé à côté de l'interface) en administrateur, attend la fin
/// et renvoie sa sortie texte. Erreur si l'utilisateur refuse l'UAC.
///
/// L'outil est lancé directement (la fenêtre UAC affiche son nom, pas celui de
/// `cmd.exe`), chaque argument est mis entre guillemets selon les règles de
/// Windows, et la sortie revient par un canal nommé réservé (aucun fichier
/// écrit par le processus administrateur) : constat CD-04.
#[cfg(windows)]
pub fn run_tool(tool: &str, args: &[&str]) -> Result<String, String> {
    use nguba_engine::elevout::{quote_arg, FLAG, PREFIX};
    use std::io::Read;
    use std::os::windows::ffi::OsStrExt;
    use std::os::windows::io::FromRawHandle;
    use windows_sys::Win32::Foundation::{CloseHandle, LocalFree, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::Security::Authorization::{ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1};
    use windows_sys::Win32::Security::SECURITY_ATTRIBUTES;
    use windows_sys::Win32::Storage::FileSystem::{FILE_FLAG_FIRST_PIPE_INSTANCE, PIPE_ACCESS_INBOUND};
    use windows_sys::Win32::System::Pipes::{ConnectNamedPipe, CreateNamedPipeW, PIPE_READMODE_BYTE, PIPE_REJECT_REMOTE_CLIENTS, PIPE_TYPE_BYTE, PIPE_WAIT};
    use windows_sys::Win32::System::Threading::{GetExitCodeProcess, WaitForSingleObject, INFINITE};
    use windows_sys::Win32::UI::Shell::{ShellExecuteExW, SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW};
    use windows_sys::Win32::UI::WindowsAndMessaging::SW_HIDE;

    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    let tool_path = exe.parent().ok_or("dossier introuvable")?.join(tool);
    if !tool_path.is_file() {
        return Err(format!("{tool} introuvable à côté de l'interface ({}).", tool_path.display()));
    }
    let wide = |s: &std::ffi::OsStr| s.encode_wide().chain(Some(0)).collect::<Vec<u16>>();

    // Canal nommé : accessible à SYSTEM, aux administrateurs et au propriétaire.
    let nanos = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_nanos()).unwrap_or(0);
    let pipe_name = format!("{PREFIX}{}-{nanos}", std::process::id());
    let sddl = wide("D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GA;;;OW)".as_ref());
    let name_w = wide(pipe_name.as_ref());
    // SAFETY: appels Win32 avec des chaînes terminées par zéro qui vivent
    // jusqu'à la fin de la fonction ; chaque handle est fermé une fois.
    unsafe {
        let mut sd = std::ptr::null_mut();
        if ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl.as_ptr(), SDDL_REVISION_1, &mut sd, std::ptr::null_mut()) == 0 {
            return Err("canal de sortie impossible (droits)".into());
        }
        let sa = SECURITY_ATTRIBUTES { nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32, lpSecurityDescriptor: sd, bInheritHandle: 0 };
        let pipe = CreateNamedPipeW(
            name_w.as_ptr(),
            PIPE_ACCESS_INBOUND | FILE_FLAG_FIRST_PIPE_INSTANCE,
            PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
            1,
            0,
            64 * 1024,
            0,
            &sa,
        );
        LocalFree(sd as _);
        if pipe == INVALID_HANDLE_VALUE {
            return Err(format!("canal de sortie impossible : {}", std::io::Error::last_os_error()));
        }
        // Lecture dans un fil : l'outil se connecte, écrit, puis se termine.
        let pipe_addr = pipe as usize;
        let reader = std::thread::spawn(move || {
            let h = pipe_addr as windows_sys::Win32::Foundation::HANDLE;
            ConnectNamedPipe(h, std::ptr::null_mut());
            let mut f = std::fs::File::from_raw_handle(h as _); // ferme le canal à la fin
            let mut buf = Vec::new();
            let _ = f.read_to_end(&mut buf);
            buf
        });

        let mut params: Vec<String> = args.iter().map(|a| quote_arg(a)).collect();
        params.push(FLAG.into());
        params.push(quote_arg(&pipe_name));
        let params_w = wide(params.join(" ").as_ref());
        let verb = wide("runas".as_ref());
        let file = wide(tool_path.as_os_str());

        let mut info: SHELLEXECUTEINFOW = std::mem::zeroed();
        info.cbSize = std::mem::size_of::<SHELLEXECUTEINFOW>() as u32;
        info.fMask = SEE_MASK_NOCLOSEPROCESS;
        info.lpVerb = verb.as_ptr();
        info.lpFile = file.as_ptr();
        info.lpParameters = params_w.as_ptr();
        info.nShow = SW_HIDE;
        let launched = ShellExecuteExW(&mut info) != 0 && !info.hProcess.is_null();
        let mut code: u32 = 1;
        if launched {
            WaitForSingleObject(info.hProcess, INFINITE);
            GetExitCodeProcess(info.hProcess, &mut code);
            CloseHandle(info.hProcess);
        }
        // Si l'outil ne s'est jamais connecté (UAC refusée, arrêt brutal), on
        // se connecte nous-mêmes pour débloquer la lecture.
        let _ = std::fs::OpenOptions::new().write(true).open(&pipe_name);
        let text = String::from_utf8_lossy(&reader.join().unwrap_or_default()).trim().to_string();
        if !launched {
            return Err("Action annulée : les droits administrateur sont nécessaires.".into());
        }
        if code == 0 {
            Ok(text)
        } else {
            Err(if text.is_empty() { format!("Échec (code {code}).") } else { text })
        }
    }
}

#[cfg(not(windows))]
pub fn run_tool(_tool: &str, _args: &[&str]) -> Result<String, String> {
    Err("Disponible uniquement sous Windows.".into())
}
