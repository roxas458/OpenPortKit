use serde::Serialize;
use std::{fs::File, io::{Read, Seek}, path::Path};

#[derive(Debug, Serialize)]
pub struct Library {
    pub path: String,
    pub machine: u16,
    pub dependencies: Vec<String>,
}
#[derive(Debug, Default, Serialize)]
pub struct Report {
    pub entries: usize,
    pub manifest_present: bool,
    pub dex_files: Vec<String>,
    pub libraries: Vec<Library>,
    pub warnings: Vec<String>,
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
        if !name.starts_with("lib/") || !name.ends_with(".so") { continue; }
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
        match goblin::elf::Elf::parse(&bytes) {
            Ok(elf) => report.libraries.push(Library {
                path: name,
                machine: elf.header.e_machine,
                dependencies: elf.libraries.iter().map(|s| s.to_string()).collect(),
            }),
            Err(_) => report.warnings.push(format!("Invalid ELF: {name}")),
        }
    }
    if !report.manifest_present { report.warnings.push("Missing AndroidManifest.xml".into()); }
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
