// Informations de version Windows (propriétés du fichier .exe) et icône.
fn main() {
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("windows") {
        return;
    }
    let mut res = tauri_winres::WindowsResource::new();
    res.set("ProductName", "CUBIC DEFENDER")
        .set("FileDescription", "CUBIC DEFENDER - service de protection en temps réel")
        .set("CompanyName", "METSIEM Éric Gabriel")
        .set("LegalCopyright", "© 2026 METSIEM Éric Gabriel. Licence Apache 2.0.")
        .set_icon("../cubic-ui/icons/icon.ico");
    if let Err(e) = res.compile() {
        println!("cargo:warning=ressources Windows non intégrées : {e}");
    }
}
