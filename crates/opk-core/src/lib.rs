use serde::Serialize;
use std::{fs::File, io::{Read, Seek}, path::Path};

#[derive(Debug, Serialize)]
pub struct Library {
    pub path: String,
    pub machine: u16,
    pub architecture: String,
    pub dependencies: Vec<String>,
}
#[derive(Debug, Default, Serialize)]
pub struct Report {
    pub entries: usize,
    pub manifest_present: bool,
    pub dex_files: Vec<String>,
    pub libraries: Vec<Library>,
    pub warnings: Vec<String>,
    pub engines: Vec<String>,
    pub apis: Vec<String>,
    pub ios_notes: Vec<String>,
    pub dex_headers: Vec<DexHeader>,
}
#[derive(Debug, Serialize)]
pub struct DexHeader {
    pub path: String,
    pub version: String,
    pub strings: u32,
    pub methods: u32,
    pub classes: u32,
}
fn dex_header(path: String, b: &[u8]) -> Option<DexHeader> {
    if b.len() < 112 || &b[..4] != b"dex\n" || b[7] != 0 { return None; }
    let u = |i: usize| u32::from_le_bytes(b[i..i+4].try_into().unwrap());
    if u(32) as usize != b.len() || u(36) != 112 || u(40) != 0x12345678 { return None; }
    Some(DexHeader { path, version: String::from_utf8_lossy(&b[4..7]).into_owned(), strings: u(56), methods: u(88), classes: u(96) })
}
fn add_unique(v: &mut Vec<String>, s: &str) {
    if !v.iter().any(|x| x == s) { v.push(s.to_owned()); }
}
pub fn analyze(path: &Path) -> Result<Report, Box<dyn std::error::Error>> {
    analyze_reader(File::open(path)?)
}
pub fn analyze_reader<R: Read + Seek>(reader: R) -> Result<Report, Box<dyn std::error::Error>> {
    let mut archive = zip::ZipArchive::new(reader)?;
    if archive.len() > 100_000 { return Err("too many archive entries".into()); }
    let mut report = Report { entries: archive.len(), ..Default::default() };
    let mut budget = 256_u64 * 1024 * 1024;
    for i in 0..archive.len() {
        let mut entry = archive.by_index(i)?;
        if entry.enclosed_name().is_none() {
            report.warnings.push("Unsafe archive path".into());
            continue;
        }
        let name = entry.name().to_owned();
        if name == "AndroidManifest.xml" { report.manifest_present = true; }
        if name.ends_with(".dex") { report.dex_files.push(name.clone()); }
        let lower = name.to_ascii_lowercase();
        for (marker, engine) in [("libunity.so", "Unity"), ("libue4.so", "Unreal Engine"), ("libunreal.so", "Unreal Engine"), ("libgodot", "Godot"), ("libcocos2d", "Cocos2d")] {
            if lower.contains(marker) { add_unique(&mut report.engines, engine); }
        }
        let dex = name.ends_with(".dex");
        if !dex && (!name.starts_with("lib/") || !name.ends_with(".so")) { continue; }
        let limit = entry.size();
        if limit > 64 * 1024 * 1024 || limit > budget {
            report.warnings.push(format!("Analysis size limit: {name}"));
            continue;
        }
        budget -= limit;
        let mut bytes = Vec::new();
        (&mut entry).take(limit + 1).read_to_end(&mut bytes)?;
        if bytes.len() as u64 != limit {
            report.warnings.push(format!("Invalid size: {name}"));
            continue;
        }
        if dex {
            match dex_header(name.clone(), &bytes) {
                Some(header) => report.dex_headers.push(header),
                None => report.warnings.push(format!("Unsupported or invalid DEX header: {name}")),
            }
            continue;
        }
        match goblin::elf::Elf::parse(&bytes) {
            Ok(elf) => report.libraries.push(Library {
                path: name,
                machine: elf.header.e_machine,
                architecture: match elf.header.e_machine { 183 => "ARM64", 40 => "ARMv7/ARM", 3 => "x86", 62 => "x86-64", _ => "unknown" }.into(),
                dependencies: elf.libraries.iter().map(|s| s.to_string()).collect(),
            }),
            Err(_) => report.warnings.push(format!("Invalid ELF: {name}")),
        }
    }
    if !report.manifest_present { report.warnings.push("Missing AndroidManifest.xml".into()); }
    for lib in &report.libraries {
        for dep in &lib.dependencies {
            for (marker, api) in [("libvulkan", "Vulkan"), ("libGLES", "OpenGL ES"), ("libEGL", "EGL"), ("libOpenSLES", "OpenSL ES"), ("libaaudio", "AAudio")] {
                if dep.starts_with(marker) { add_unique(&mut report.apis, api); }
            }
        }
    }
    if !report.libraries.is_empty() { report.ios_notes.push("Android ELF libraries require rebuilding or a compatible runtime; ARM64 alone is insufficient.".into()); }
    if !report.dex_files.is_empty() { report.ios_notes.push("DEX requires source migration or a compatible managed runtime.".into()); }
    if !report.apis.is_empty() { report.ios_notes.push("Detected Android graphics/audio dependencies require platform adaptation.".into()); }
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn rejects_invalid_archive() {
        assert!(analyze_reader(std::io::Cursor::new(b"not an apk")).is_err());
    }
}
