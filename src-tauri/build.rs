// 19-nov-2026: lista de comandos propios de la app. Con esta lista Tauri crea un permiso «allow-<comando>» por cada uno, y
// el cPanel los pone en capabilities/default.json (escritorio-helper.php). Sin esto, las páginas del servidor (el panel)
// recibían «Command opciones not allowed by ACL» al abrir el engranaje. Si se agrega un comando en src/lib.rs, va aquí también.
const COMANDOS: &[&str] = &[
    "leer_config",
    "opciones",
    "aplicar",
    "restablecer",
    "abrir_config",
    "cerrar_config",
    "recargar",
    "ir_inicio",
    "abrir_descargas",
    "imprimir",
    "abrir_enlace",
    // 22-nov-2026: asistente local (src/ia.rs)
    "abrir_asistente",
    "ia_estado",
    "ia_chat",
    "ia_guardar",
    "ia_descargar",
    "ia_instalar_ollama",
    // 20-dic-2026: firma e-CF (src/firma.rs). cert_importar y cert_borrar van solo en la capacidad «certificado» (ventana local).
    "abrir_certificado",
    "cerrar_certificado",
    "cert_estado",
    "cert_ventana",
    "cert_importar",
    "cert_borrar",
    "cert_firmar_portal",
    "firmar_ecf",
    // 20-dic-2026: autenticación DGII en la app (src/dgii.rs); el token no sale de la app
    "dgii_autenticar",
    "dgii_token_estado",
    // F4-02: envíos y consulta desde la app (src/dgii.rs)
    "dgii_enviar",
    "dgii_consultar",
    "dgii_directorio",
    // 20-dic-2026: PIN (src/pin.rs). pin_verificar y cerrar_pin solo en la capacidad «pin» (ventana local).
    "pin_estado",
    "pin_verificar",
    "pin_bloquear",
    "cerrar_pin",
];

fn main() {
    tauri_build::try_build(tauri_build::Attributes::new().app_manifest(tauri_build::AppManifest::new().commands(COMANDOS)))
        .expect("No se pudo preparar la app (tauri-build)");
}
