//! Petits utilitaires d'accès au registre Windows.

use windows_sys::Win32::System::Registry::*;

pub use windows_sys::Win32::System::Registry::{HKEY, HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE};

pub fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain([0]).collect()
}

pub struct Key(HKEY);

impl Drop for Key {
    fn drop(&mut self) {
        unsafe {
            RegCloseKey(self.0);
        }
    }
}

/// Une valeur : nom, type (REG_SZ...), données brutes.
pub struct Value {
    pub name: String,
    pub ty: u32,
    pub data: Vec<u8>,
}

impl Value {
    pub fn string(&self) -> Option<String> {
        if self.ty != REG_SZ && self.ty != REG_EXPAND_SZ {
            return None;
        }
        let u: Vec<u16> = (0..self.data.len() / 2)
            .map(|i| u16::from_le_bytes([self.data[2 * i], self.data[2 * i + 1]]))
            .take_while(|&c| c != 0)
            .collect();
        Some(String::from_utf16_lossy(&u))
    }

    pub fn qword(&self) -> Option<u64> {
        match self.data.len() {
            8 => Some(u64::from_le_bytes(self.data[..8].try_into().ok()?)),
            4 => Some(u32::from_le_bytes(self.data[..4].try_into().ok()?) as u64),
            _ => None,
        }
    }
}

impl Key {
    pub fn open(root: HKEY, path: &str) -> Option<Key> {
        Self::open_with(root, path, KEY_READ)
    }

    pub fn open_with(root: HKEY, path: &str, access: u32) -> Option<Key> {
        let mut h: HKEY = std::ptr::null_mut();
        let r = unsafe { RegOpenKeyExW(root, wide(path).as_ptr(), 0, access, &mut h) };
        (r == 0).then_some(Key(h))
    }

    /// Ouvre la clé en écriture, en la créant si besoin.
    pub fn create(root: HKEY, path: &str) -> Result<Key, String> {
        let mut h: HKEY = std::ptr::null_mut();
        let r = unsafe {
            RegCreateKeyExW(root, wide(path).as_ptr(), 0, std::ptr::null(), 0, KEY_READ | KEY_WRITE, std::ptr::null(), &mut h, std::ptr::null_mut())
        };
        if r == 0 {
            Ok(Key(h))
        } else {
            Err(format!("ouverture du registre impossible ({path}) : code {r}{}", if r == 5 { " (droits administrateur nécessaires)" } else { "" }))
        }
    }

    pub fn subkeys(&self) -> Vec<String> {
        let mut out = Vec::new();
        let mut i = 0;
        loop {
            let mut name = [0u16; 512];
            let mut len = name.len() as u32;
            let r = unsafe {
                RegEnumKeyExW(self.0, i, name.as_mut_ptr(), &mut len, std::ptr::null(), std::ptr::null_mut(), std::ptr::null_mut(), std::ptr::null_mut())
            };
            if r != 0 {
                break;
            }
            out.push(String::from_utf16_lossy(&name[..len as usize]));
            i += 1;
        }
        out
    }

    pub fn values(&self) -> Vec<Value> {
        let mut out = Vec::new();
        let mut i = 0;
        loop {
            let mut name = vec![0u16; 16384];
            let mut nlen = name.len() as u32;
            let mut data = vec![0u8; 8192];
            let mut dlen = data.len() as u32;
            let mut ty = 0u32;
            let r = unsafe { RegEnumValueW(self.0, i, name.as_mut_ptr(), &mut nlen, std::ptr::null(), &mut ty, data.as_mut_ptr(), &mut dlen) };
            if r == 234 {
                // ERROR_MORE_DATA : valeur trop grande, on l'ignore.
                i += 1;
                continue;
            }
            if r != 0 {
                break;
            }
            data.truncate(dlen as usize);
            out.push(Value { name: String::from_utf16_lossy(&name[..nlen as usize]), ty, data });
            i += 1;
        }
        out
    }

    pub fn value(&self, name: &str) -> Option<Value> {
        let mut data = vec![0u8; 8192];
        let mut dlen = data.len() as u32;
        let mut ty = 0u32;
        let r = unsafe { RegQueryValueExW(self.0, wide(name).as_ptr(), std::ptr::null(), &mut ty, data.as_mut_ptr(), &mut dlen) };
        if r != 0 {
            return None;
        }
        data.truncate(dlen as usize);
        Some(Value { name: name.to_string(), ty, data })
    }

    pub fn set_binary(&self, name: &str, data: &[u8]) -> Result<(), String> {
        let r = unsafe { RegSetValueExW(self.0, wide(name).as_ptr(), 0, REG_BINARY, data.as_ptr(), data.len() as u32) };
        if r == 0 {
            Ok(())
        } else {
            Err(format!("écriture du registre impossible : code {r}"))
        }
    }
}

/// Développe les variables d'environnement (%SystemRoot%...).
pub fn expand_env(s: &str) -> String {
    use windows_sys::Win32::System::Environment::ExpandEnvironmentStringsW;
    if !s.contains('%') {
        return s.to_string();
    }
    let w = wide(s);
    let mut buf = vec![0u16; 2048];
    let n = unsafe { ExpandEnvironmentStringsW(w.as_ptr(), buf.as_mut_ptr(), buf.len() as u32) } as usize;
    if n == 0 || n > buf.len() {
        return s.to_string();
    }
    String::from_utf16_lossy(&buf[..n - 1])
}
