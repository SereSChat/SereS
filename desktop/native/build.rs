// Puts the SereS icon and version into seres.exe (Windows only).
fn main() {
    #[cfg(windows)]
    {
        let mut res = winresource::WindowsResource::new();
        res.set_icon("assets/seres.ico")
            .set("ProductName", "SereS")
            .set("FileDescription", "SereS")
            .set("CompanyName", "SereS")
            .set("LegalCopyright", "MIT License");
        if let Err(error) = res.compile() {
            println!("cargo:warning=could not embed the icon: {error}");
        }
    }
    println!("cargo:rerun-if-changed=assets/seres.ico");
}
