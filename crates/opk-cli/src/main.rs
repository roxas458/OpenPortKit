fn main() -> Result<(), Box<dyn std::error::Error>> {
    let path = std::env::args_os().nth(1).ok_or("Usage: opk-cli <file.apk>")?;
    let report = opk_core::analyze(std::path::Path::new(&path))?;
    println!("{}", serde_json::to_string_pretty(&report)?);
    Ok(())
}
