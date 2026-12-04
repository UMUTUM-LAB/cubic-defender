//! Fonctions propres à Windows : état du service et lancement d'un outil
//! avec les droits administrateur (fenêtre UAC).

#[cfg(windows)]
pub fn service_state() -> String {
    use windows_service::service::{ServiceAccess, ServiceState};
    use windows_service::service_manager::{ServiceManager, ServiceManagerAccess};
    let Ok(m) = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT) else {
        return "unknown".into();
    };
    let Ok(svc) = m.open_service("CubicDefender", ServiceAccess::QUERY_STATUS) else {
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
#[cfg(windows)]
pub fn run_tool(tool: &str, args: &[&str]) -> Result<String, String> {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Foundation::CloseHandle;
    use windows_sys::Win32::System::Threading::{GetExitCodeProcess, WaitForSingleObject, INFINITE};
    use windows_sys::Win32::UI::Shell::{ShellExecuteExW, SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW};
    use windows_sys::Win32::UI::WindowsAndMessaging::SW_HIDE;

    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    let tool_path = exe.parent().ok_or("dossier introuvable")?.join(tool);
    if !tool_path.is_file() {
        return Err(format!("{tool} introuvable à côté de l'interface ({}).", tool_path.display()));
    }
    // La sortie est redirigée vers un fichier temporaire pour pouvoir l'afficher.
    let out = std::env::temp_dir().join(format!("cubic-ui-{}.txt", std::process::id()));
    let _ = std::fs::remove_file(&out);
    let params = format!(
        "/d /c \"\"{}\" {} > \"{}\" 2>&1\"",
        tool_path.display(),
        args.join(" "),
        out.display()
    );

    let wide = |s: &std::ffi::OsStr| s.encode_wide().chain(Some(0)).collect::<Vec<u16>>();
    let verb = wide("runas".as_ref());
    let file = wide("cmd.exe".as_ref());
    let params_w = wide(params.as_ref());

    // SAFETY: structure initialisée à zéro puis remplie ; les chaînes vivent
    // jusqu'à la fin de la fonction ; le handle est fermé après usage.
    unsafe {
        let mut info: SHELLEXECUTEINFOW = std::mem::zeroed();
        info.cbSize = std::mem::size_of::<SHELLEXECUTEINFOW>() as u32;
        info.fMask = SEE_MASK_NOCLOSEPROCESS;
        info.lpVerb = verb.as_ptr();
        info.lpFile = file.as_ptr();
        info.lpParameters = params_w.as_ptr();
        info.nShow = SW_HIDE;
        if ShellExecuteExW(&mut info) == 0 || info.hProcess.is_null() {
            return Err("Action annulée : les droits administrateur sont nécessaires.".into());
        }
        WaitForSingleObject(info.hProcess, INFINITE);
        let mut code: u32 = 1;
        GetExitCodeProcess(info.hProcess, &mut code);
        CloseHandle(info.hProcess);
        let text = std::fs::read_to_string(&out).unwrap_or_default().trim().to_string();
        let _ = std::fs::remove_file(&out);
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
