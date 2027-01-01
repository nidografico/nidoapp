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
    // 27-dic-2026: ¿la DGII recibió estos e-NCF? (antes de liberar los que una PC no usó)
    "dgii_trackids",
    // 20-dic-2026: PIN (src/pin.rs). pin_verificar y cerrar_pin solo en la capacidad «pin» (ventana local).
    "pin_estado",
    "pin_verificar",
    "pin_bloquear",
    "cerrar_pin",
    // 22-dic-2026 (carta INDOTEL): reglas de firma automática; solo la ventana local «certificado»
    "reglas_firma",
    "reglas_firma_guardar",
    // 21-dic-2026 (F9-02): copia local para vender sin internet (src/offline.rs). La copia solo se lee en la app.
    "offline_pc",
    "offline_copia_guardar",
    "offline_rescate_confirmado",
    "offline_estado",
    "offline_rescatar",
    // F9-03: bloques de e-NCF de esta PC
    "offline_bloques",
    "offline_bloques_guardar",
    "offline_ventas_por_subir",
    "offline_ventas_subidas",
    "offline_retirar",
    // F9-04: ventana local de venta sin conexión (ui/venta.html). Solo abrir_venta_offline va en la capacidad del panel.
    "abrir_venta_offline",
    "cerrar_venta_offline",
    "offline_empresas",
    "offline_contingencia",
    "offline_motivo_guardar",
    "offline_motivos",
    "offline_venta_datos",
    "offline_emitir",
    // F9-08: entrada con el PIN de venta de cada usuario (solo la ventana de venta)
    "offline_usuario_entrar",
    "offline_usuario_salir",
    // 22-dic-2026: ticket directo a la impresora POS (src/impresora.rs). imprimir_listo solo en la capacidad «impresion».
    "impresora_lista",
    "impresora_guardar",
    "imprimir_ticket",
    "imprimir_prueba",
    "imprimir_ticket_vista",
    "imprimir_listo",
    // 23-dic-2026: impresión directa sin driver (ESC/POS crudo). imprimir_crudo: ventana «imp-…» y venta sin conexión
    "impresora_modo",
    "imprimir_crudo",
];

fn main() {
    tauri_build::try_build(tauri_build::Attributes::new().app_manifest(tauri_build::AppManifest::new().commands(COMANDOS)))
        .expect("No se pudo preparar la app (tauri-build)");
}
