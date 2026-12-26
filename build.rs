fn main() {
    #[cfg(windows)]
    {
        let mut res = winresource::WindowsResource::new();
        res.set_icon("assets/airlock.ico");
        if let Err(err) = res.compile() {
            eprintln!("cargo:warning=No se pudo compilar el recurso de icono Windows: {err}");
        }
    }
}
