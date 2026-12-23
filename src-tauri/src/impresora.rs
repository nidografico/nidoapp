// 22-dic-2026 (pedido de Erick): impresión directa del ticket a la impresora POS, sin la ventana de imprimir.
// - La impresora se escoge una vez por computadora en el engranaje (ui/config.html); se guarda en impresora.json.
// - Solo tickets: la factura carta sigue con la ventana normal (para escoger otra impresora).
// - Ticket de la web (venta rápida): se abre en una ventana pequeña fuera de la pantalla («imp-…»); cuando el ticket y sus
//   QR terminan de cargar, esa ventana llama imprimir_listo, se imprime sin diálogo y se cierra sola.
// - Ticket de la venta sin conexión (ui/venta.html): se imprime la misma ventana (su CSS de impresión deja solo el ticket).
// - Hoja de 80 mm de ancho y el alto justo del ticket (como hace el navegador con «size: 80mm auto»), para no gastar papel.
// - Si no hay impresora escogida o no aparece, la página abre la ventana de imprimir de siempre con un aviso
//   (códigos SIN_IMPRESORA / NO_ENCONTRADA / NO_TICKET / TIEMPO / FALLO: …).
// Windows: WebView2 (ICoreWebView2_16::Print con PrinterName). Mac: WKWebView printOperation sin panel.
// 23-dic-2026 (Erick: «en Mac sale un montón de errores y el ticket no para de imprimir»): en Mac, print() desde un marco
// oculto no abre la vista previa (WKWebView manda directo a la impresora predeterminada). imprimir_ticket_vista abre el
// ticket en la ventana de impresión fuera de la pantalla y muestra el diálogo de macOS (con su vista previa), con la hoja
// de 80 mm y la impresora de tickets ya escogidas. La persona confirma o cancela («CANCELADO»).
// 23-dic-2026 (Erick: «texto raro sin parar» con la «Impresora PostScript genérica» del Mac): impresión DIRECTA, sin driver.
// El ticket se dibuja como imagen dentro de su ventana (html2canvas, en src/vendor, MIT), se pasa a ESC/POS (GS v 0, la
// orden de imagen que entienden casi todas las térmicas) y los bytes van crudos a la impresora: Windows con WritePrinter
// (tipo RAW) y Mac con «lp -o raw» (se salta el driver). Se escoge en el engranaje: «Directa (sin driver)» o «Con el driver»;
// de fábrica Directa en Mac y Con el driver en Windows (allá ya funcionaba). Papel de 80 mm (576 puntos) o 58 mm (384).
use serde_json::{json, Value};
use std::collections::{HashMap, HashSet};
use std::sync::{mpsc, Arc, Mutex, OnceLock};
use std::time::Duration;
use tauri::{AppHandle, Manager, Url, WebviewUrl, WebviewWindowBuilder};

/// Ancho del ticket (igual que app/pages/ventas/imprimir-ticket.php y ui/venta.html)
const ANCHO_MM: f64 = 80.0;
/// Holgura al final del ticket (el alto se mide en pantalla; al imprimir cambia un poco)
const EXTRA_PX: f64 = 24.0;

type Fin = Box<dyn FnOnce(Result<(), String>) + Send + 'static>;

/// Ventanas de impresión esperando su ticket: etiqueta → aviso de cómo terminó
fn pendientes() -> &'static Mutex<HashMap<String, mpsc::Sender<Result<(), String>>>> {
    static P: OnceLock<Mutex<HashMap<String, mpsc::Sender<Result<(), String>>>>> = OnceLock::new();
    P.get_or_init(|| Mutex::new(HashMap::new()))
}

/// Ventanas de impresión que muestran el diálogo de macOS en vez de imprimir solas
fn con_dialogo() -> &'static Mutex<HashSet<String>> {
    static D: OnceLock<Mutex<HashSet<String>>> = OnceLock::new();
    D.get_or_init(|| Mutex::new(HashSet::new()))
}

fn ruta(app: &AppHandle) -> Option<std::path::PathBuf> {
    app.path().app_config_dir().ok().map(|d| d.join("impresora.json"))
}

fn guardado(app: &AppHandle) -> Value {
    ruta(app)
        .and_then(|r| std::fs::read_to_string(r).ok())
        .and_then(|t| serde_json::from_str::<Value>(&t).ok())
        .unwrap_or_else(|| json!({}))
}

fn elegida(app: &AppHandle) -> String {
    guardado(app).get("ticket").and_then(|x| x.as_str()).map(|s| s.trim().to_string()).unwrap_or_default()
}

/// «directo» (ESC/POS crudo, sin driver) o «driver». Sin escoger: directo en Mac, driver en Windows.
fn modo(app: &AppHandle) -> String {
    match guardado(app).get("modo").and_then(|x| x.as_str()) {
        Some("directo") => "directo".into(),
        Some("driver") => "driver".into(),
        _ => if cfg!(target_os = "macos") { "directo".into() } else { "driver".into() },
    }
}

/// Ancho del papel en mm: 80 (de fábrica) o 58
fn papel(app: &AppHandle) -> u32 {
    if guardado(app).get("papel").and_then(|x| x.as_u64()) == Some(58) { 58 } else { 80 }
}

/// Puntos por línea de la impresora: 576 en 80 mm (72 mm imprimibles a 203 ppp), 384 en 58 mm
fn puntos(app: &AppHandle) -> u32 {
    if papel(app) == 58 { 384 } else { 576 }
}

// ---------- Lista de impresoras de esta computadora ----------

#[cfg(windows)]
fn impresoras() -> (Vec<String>, String) {
    use windows::core::PWSTR;
    use windows::Win32::Graphics::Printing::{
        EnumPrintersW, GetDefaultPrinterW, PRINTER_ENUM_CONNECTIONS, PRINTER_ENUM_LOCAL, PRINTER_INFO_4W,
    };
    let mut lista = Vec::new();
    unsafe {
        let flags = PRINTER_ENUM_LOCAL | PRINTER_ENUM_CONNECTIONS;
        let (mut necesita, mut cuantas) = (0u32, 0u32);
        let _ = EnumPrintersW(flags, None, 4, None, &mut necesita, &mut cuantas);
        if necesita > 0 {
            // u64 para que el bloque quede alineado (PRINTER_INFO_4W lleva punteros)
            let mut buf = vec![0u64; (necesita as usize).div_ceil(8)];
            let bytes = std::slice::from_raw_parts_mut(buf.as_mut_ptr() as *mut u8, necesita as usize);
            if EnumPrintersW(flags, None, 4, Some(bytes), &mut necesita, &mut cuantas).is_ok() {
                let info = std::slice::from_raw_parts(buf.as_ptr() as *const PRINTER_INFO_4W, cuantas as usize);
                for p in info {
                    if let Ok(n) = p.pPrinterName.to_string() {
                        if !n.trim().is_empty() && !lista.contains(&n) {
                            lista.push(n);
                        }
                    }
                }
            }
        }
    }
    let mut pred = String::new();
    unsafe {
        let mut largo = 0u32;
        let _ = GetDefaultPrinterW(None, &mut largo);
        if largo > 0 {
            let mut b = vec![0u16; largo as usize];
            if GetDefaultPrinterW(Some(PWSTR(b.as_mut_ptr())), &mut largo).as_bool() {
                pred = String::from_utf16_lossy(&b[..b.iter().position(|&c| c == 0).unwrap_or(b.len())]);
            }
        }
    }
    (lista, pred)
}

#[cfg(target_os = "macos")]
fn impresoras() -> (Vec<String>, String) {
    use objc2_app_kit::{NSPrintInfo, NSPrinter};
    let nombres = NSPrinter::printerNames();
    let lista = nombres.iter().map(|n| n.to_string()).collect::<Vec<_>>();
    let pred = NSPrintInfo::defaultPrinter().map(|p| p.name().to_string()).unwrap_or_default();
    (lista, pred)
}

#[tauri::command]
pub fn impresora_lista(app: AppHandle) -> Value {
    let (lista, pred) = impresoras();
    json!({ "impresoras": lista, "predeterminada": pred, "elegida": elegida(&app), "modo": modo(&app), "papel": papel(&app) })
}

/// Lo que necesita saber la página para escoger cómo imprimir (sin pasarle la lista de impresoras)
#[tauri::command]
pub fn impresora_modo(app: AppHandle) -> Value {
    json!({ "modo": modo(&app), "papel": papel(&app), "impresora": impresora_lista_para_usar(&app).is_ok() })
}

/// Guarda la impresora de tickets de esta computadora («» = ninguna: vuelve la ventana de imprimir de siempre).
/// `modo` («directo» | «driver») y `papel` (80 | 58) son opcionales: sin ellos se conserva lo que había.
#[tauri::command]
pub fn impresora_guardar(app: AppHandle, nombre: Option<String>, modo: Option<String>, papel: Option<u32>) -> Result<Value, String> {
    let antes = guardado(&app);
    let nombre = match nombre {
        Some(n) => n.trim().to_string(),
        None => elegida(&app),
    };
    if !nombre.is_empty() && !impresoras().0.contains(&nombre) {
        return Err("Esa impresora no está instalada en esta computadora.".into());
    }
    let modo = match modo.as_deref() {
        Some("directo") | Some("driver") => modo.clone(),
        Some(_) => return Err("Modo de impresión no válido.".into()),
        None => antes.get("modo").and_then(|x| x.as_str()).map(|s| s.to_string()),
    };
    let papel = match papel {
        Some(58) | Some(80) => papel,
        Some(_) => return Err("El papel es de 80 o de 58 mm.".into()),
        None => antes.get("papel").and_then(|x| x.as_u64()).map(|x| x as u32),
    };
    let r = ruta(&app).ok_or("No se encontró la carpeta de la app")?;
    if let Some(d) = r.parent() {
        std::fs::create_dir_all(d).map_err(|e| e.to_string())?;
    }
    let mut v = json!({ "ticket": nombre });
    if let Some(m) = modo {
        v["modo"] = json!(m);
    }
    if let Some(p) = papel {
        v["papel"] = json!(p);
    }
    std::fs::write(&r, v.to_string()).map_err(|e| e.to_string())?;
    Ok(impresora_lista(app))
}

/// La impresora escogida, si sigue instalada
fn impresora_lista_para_usar(app: &AppHandle) -> Result<String, String> {
    let nombre = elegida(app);
    if nombre.is_empty() {
        return Err("SIN_IMPRESORA".into());
    }
    if !impresoras().0.contains(&nombre) {
        return Err("NO_ENCONTRADA".into());
    }
    Ok(nombre)
}

// ---------- Impresión directa (ESC/POS crudo, sin driver) ----------

/// html2canvas 1.4.1 (MIT, src/vendor/LICENSE-html2canvas.txt): dibuja el ticket como imagen dentro de su ventana
const H2C_JS: &str = include_str!("vendor/html2canvas.min.js");

/// Trabajos de impresión directa esperando los bytes de su ventana: id → (aviso, impresora, ventana que se cierra al final)
struct Trabajo {
    tx: mpsc::Sender<Result<(), String>>,
    nombre: String,
    cerrar: Option<String>,
}

fn trabajos() -> &'static Mutex<HashMap<String, Trabajo>> {
    static T: OnceLock<Mutex<HashMap<String, Trabajo>>> = OnceLock::new();
    T.get_or_init(|| Mutex::new(HashMap::new()))
}

/// JS que dibuja `selector` a `ancho` puntos, lo pasa a ESC/POS y devuelve los bytes con imprimir_crudo.
/// Blanco y negro por umbral (el ticket es texto negro sobre blanco); bandas de 255 filas (GS v 0), avance y corte parcial.
fn raster_js(id: &str, selector: &str, ancho: u32) -> String {
    format!(
        r#";(function () {{
    var id = {id}, sel = {sel}, W = {ancho};
    function enviar(datos, error) {{
        try {{ window.__TAURI_INTERNALS__.invoke('imprimir_crudo', {{ id: id, datos: datos, error: error }}); }} catch (e) {{}}
    }}
    function fallo(e) {{ enviar('', String((e && e.message) || e || 'sin detalle')); }}
    try {{
        var el = document.querySelector(sel);
        if (!el || typeof html2canvas !== 'function') {{ fallo(el ? 'no cargó el dibujo del ticket' : 'NO_TICKET'); return; }}
        var ancho = el.getBoundingClientRect().width || 1;
        html2canvas(el, {{
            scale: W / ancho, backgroundColor: '#ffffff', useCORS: true, logging: false,
            ignoreElements: function (n) {{ return !!(n.classList && (n.classList.contains('no-print') || n.classList.contains('ticket-actions'))); }}
        }}).then(function (c) {{
            var w = c.width, h = c.height, d = c.getContext('2d').getImageData(0, 0, w, h).data;
            // 23-dic-2026 (Erick, Mac: «imprimo y sale bien, lo vuelvo a imprimir y el logo sale con código… y así»): un
            // trabajo anterior (el driver del Mac u otro programa) puede dejar la impresora esperando el resto de una imagen;
            // los primeros bytes del ticket siguiente (el logo, arriba) se los come como imagen y salen como basura. Antes de
            // empezar: una banda de ceros (la impresora los ignora si está lista; si esperaba imagen, la completa en blanco)
            // y ESC @ (reiniciar).
            var bw = Math.ceil(W / 8), out = new Array(bw * 255).fill(0);
            out.push(0x1b, 0x40);
            for (var y0 = 0; y0 < h; y0 += 255) {{
                var hh = Math.min(255, h - y0);
                out.push(0x1d, 0x76, 0x30, 0, bw & 255, bw >> 8, hh & 255, hh >> 8);
                for (var y = y0; y < y0 + hh; y++) {{
                    for (var bx = 0; bx < bw; bx++) {{
                        var b = 0;
                        for (var k = 0; k < 8; k++) {{
                            var x = bx * 8 + k;
                            if (x >= w) continue;
                            var i = (y * w + x) * 4;
                            if (d[i + 3] > 40 && (d[i] * 299 + d[i + 1] * 587 + d[i + 2] * 114) < 170000) b |= 0x80 >> k;
                        }}
                        out.push(b);
                    }}
                }}
            }}
            out.push(0x1b, 0x64, 4, 0x1d, 0x56, 0x42, 0);
            var bin = '';
            for (var j = 0; j < out.length; j += 8192) bin += String.fromCharCode.apply(null, out.slice(j, j + 8192));
            enviar(btoa(bin), null);
        }}).catch(fallo);
    }} catch (e) {{ fallo(e); }}
}})();"#,
        id = serde_json::to_string(id).unwrap_or_default(),
        sel = serde_json::to_string(selector).unwrap_or_default(),
        ancho = ancho
    )
}

/// Empieza un trabajo directo en `webview`: carga html2canvas, dibuja `selector` y espera los bytes (imprimir_crudo)
fn empezar_directo(app: &AppHandle, webview: &tauri::Webview, selector: &str, nombre: String, cerrar: Option<String>, tx: mpsc::Sender<Result<(), String>>) {
    let id = format!(
        "tk-{}-{}",
        std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_nanos()).unwrap_or(0),
        webview.label()
    );
    let js = format!("{}\n{}", H2C_JS, raster_js(&id, selector, puntos(app)));
    if let Ok(mut t) = trabajos().lock() {
        t.insert(id.clone(), Trabajo { tx, nombre, cerrar });
    }
    if let Err(e) = webview.eval(&js) {
        if let Some(t) = trabajos().lock().ok().and_then(|mut t| t.remove(&id)) {
            let _ = t.tx.send(Err(format!("FALLO: {e}")));
        }
    }
}

/// Lo llama la página con los bytes ESC/POS del ticket (o el error al dibujarlo). Solo trabajos empezados por la app.
#[tauri::command]
pub async fn imprimir_crudo(app: AppHandle, id: String, datos: String, error: Option<String>) -> Result<(), String> {
    use base64::Engine;
    let Some(t) = trabajos().lock().ok().and_then(|mut t| t.remove(&id)) else {
        return Err("No permitido".into());
    };
    let r = match error.filter(|e| !e.trim().is_empty()) {
        Some(e) if e == "NO_TICKET" => Err("NO_TICKET".to_string()),
        Some(e) => Err(format!("FALLO: {e}")),
        None => match base64::engine::general_purpose::STANDARD.decode(datos.as_bytes()) {
            Ok(b) if b.len() > 10 => {
                let nombre = t.nombre.clone();
                tauri::async_runtime::spawn_blocking(move || enviar_crudo(&nombre, &b)).await.unwrap_or(Err("FALLO: se interrumpió".into()))
            }
            _ => Err("FALLO: el ticket salió vacío".into()),
        },
    };
    let _ = t.tx.send(r);
    if let Some(etiqueta) = t.cerrar {
        std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(800));
            if let Some(w) = app.get_webview_window(&etiqueta) {
                let _ = w.close();
            }
        });
    }
    Ok(())
}

/// Windows: los bytes van tal cual a la cola de la impresora (tipo RAW: el driver no los toca)
#[cfg(windows)]
fn enviar_crudo(nombre: &str, datos: &[u8]) -> Result<(), String> {
    use windows::core::{HSTRING, PWSTR};
    use windows::Win32::Graphics::Printing::{
        ClosePrinter, EndDocPrinter, EndPagePrinter, OpenPrinterW, StartDocPrinterW, StartPagePrinter, WritePrinter, DOC_INFO_1W, PRINTER_HANDLE,
    };
    unsafe {
        let mut h = PRINTER_HANDLE::default();
        OpenPrinterW(&HSTRING::from(nombre), &mut h, None).map_err(|e| format!("FALLO: no se pudo abrir la impresora ({e})"))?;
        let mut doc: Vec<u16> = "Ticket\0".encode_utf16().collect();
        let mut tipo: Vec<u16> = "RAW\0".encode_utf16().collect();
        let info = DOC_INFO_1W { pDocName: PWSTR(doc.as_mut_ptr()), pOutputFile: PWSTR::null(), pDatatype: PWSTR(tipo.as_mut_ptr()) };
        let r = (|| {
            if StartDocPrinterW(h, 1, &info) == 0 {
                return Err("FALLO: la impresora no aceptó el trabajo".to_string());
            }
            let mut r = Ok(());
            if StartPagePrinter(h).as_bool() {
                let mut escritos = 0u32;
                if !WritePrinter(h, datos.as_ptr() as *const _, datos.len() as u32, &mut escritos).as_bool() || escritos as usize != datos.len() {
                    r = Err("FALLO: no se pudo enviar el ticket completo".to_string());
                }
                let _ = EndPagePrinter(h);
            } else {
                r = Err("FALLO: la impresora no empezó la página".to_string());
            }
            let _ = EndDocPrinter(h);
            r
        })();
        let _ = ClosePrinter(h);
        r
    }
}

/// Mac: «lp -o raw» manda los bytes sin pasar por el filtro del driver (con la «PostScript genérica» salía texto raro)
#[cfg(target_os = "macos")]
fn enviar_crudo(nombre: &str, datos: &[u8]) -> Result<(), String> {
    let cola = cola_cups(nombre);
    let archivo = std::env::temp_dir().join(format!(
        "ticket-{}.bin",
        std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_millis()).unwrap_or(0)
    ));
    std::fs::write(&archivo, datos).map_err(|e| format!("FALLO: {e}"))?;
    let salida = std::process::Command::new("/usr/bin/lp").arg("-d").arg(&cola).arg("-o").arg("raw").arg(&archivo).output();
    let _ = std::fs::remove_file(&archivo);
    match salida {
        Ok(o) if o.status.success() => Ok(()),
        Ok(o) => Err(format!("FALLO: {}", String::from_utf8_lossy(&o.stderr).trim())),
        Err(e) => Err(format!("FALLO: {e}")),
    }
}

/// Nombre de la cola CUPS de la impresora: macOS muestra el nombre bonito («POS-80 Printer») y lp quiere la cola
/// («POS_80_Printer»). Se busca la cola cuyo printer-info es ese nombre; si no, el nombre con _ en vez de símbolos.
#[cfg(target_os = "macos")]
fn cola_cups(nombre: &str) -> String {
    let colas: Vec<String> = std::process::Command::new("/usr/bin/lpstat")
        .arg("-e")
        .output()
        .map(|o| String::from_utf8_lossy(&o.stdout).lines().map(|l| l.trim().to_string()).filter(|l| !l.is_empty()).collect())
        .unwrap_or_default();
    if colas.iter().any(|c| c == nombre) {
        return nombre.to_string();
    }
    for c in &colas {
        if let Ok(o) = std::process::Command::new("/usr/bin/lpoptions").arg("-p").arg(c).output() {
            if info_cups(&String::from_utf8_lossy(&o.stdout)).as_deref() == Some(nombre) {
                return c.clone();
            }
        }
    }
    nombre.chars().map(|ch| if ch.is_ascii_alphanumeric() || ch == '-' { ch } else { '_' }).collect()
}

/// printer-info=… de la salida de lpoptions (con comillas simples o con espacios escapados)
#[cfg(any(target_os = "macos", test))]
fn info_cups(salida: &str) -> Option<String> {
    let i = salida.find("printer-info=")? + "printer-info=".len();
    let resto = &salida[i..];
    if let Some(r) = resto.strip_prefix('\'') {
        return r.find('\'').map(|f| r[..f].to_string());
    }
    let mut v = String::new();
    let mut esc = false;
    for ch in resto.chars() {
        if esc {
            v.push(ch);
            esc = false;
        } else if ch == '\\' {
            esc = true;
        } else if ch == ' ' {
            break;
        } else {
            v.push(ch);
        }
    }
    Some(v)
}

#[cfg(not(any(windows, target_os = "macos")))]
fn enviar_crudo(_nombre: &str, _datos: &[u8]) -> Result<(), String> {
    Err("FALLO: la impresión directa no está disponible en este sistema".into())
}

#[cfg(test)]
mod pruebas_directo {
    #[test]
    fn info_de_lpoptions() {
        assert_eq!(super::info_cups("copies=1 printer-info='POS-80 Printer' printer-is-shared=false").as_deref(), Some("POS-80 Printer"));
        assert_eq!(super::info_cups("device-uri=usb://x printer-info=POS\\ 80 printer-type=1").as_deref(), Some("POS 80"));
        assert_eq!(super::info_cups("copies=1"), None);
    }
    #[test]
    fn js_del_raster_lleva_el_ancho_y_el_corte() {
        let js = super::raster_js("tk-1", ".ticket-container", 576);
        assert!(js.contains("W = 576") && js.contains("\".ticket-container\"") && js.contains("0x1d, 0x56, 0x42"));
    }
}

// ---------- Imprimir una página sin diálogo ----------

/// Manda la página de `webview` a la impresora `nombre`. `alto_px` > 0: hoja de 80 mm × ese alto; 0: hoja de la impresora.
fn imprimir_pagina(webview: &tauri::Webview, nombre: String, alto_px: f64, fin: Fin) {
    let fin = Arc::new(Mutex::new(Some(fin)));
    let fin_error = fin.clone();
    let avisar = move |f: &Arc<Mutex<Option<Fin>>>, r: Result<(), String>| {
        if let Some(cb) = f.lock().ok().and_then(|mut g| g.take()) {
            cb(r);
        }
    };
    let avisar_error = avisar.clone();
    let r = webview.with_webview(move |pw| {
        #[cfg(windows)]
        unsafe {
            use webview2_com::Microsoft::Web::WebView2::Win32::{
                ICoreWebView2Environment6, ICoreWebView2PrintSettings2, ICoreWebView2_16, COREWEBVIEW2_PRINT_MEDIA_SIZE_CUSTOM,
                COREWEBVIEW2_PRINT_MEDIA_SIZE_DEFAULT, COREWEBVIEW2_PRINT_ORIENTATION_PORTRAIT, COREWEBVIEW2_PRINT_STATUS_PRINTER_UNAVAILABLE,
                COREWEBVIEW2_PRINT_STATUS_SUCCEEDED,
            };
            use webview2_com::PrintCompletedHandler;
            use windows::core::{Interface, HSTRING};
            let fin_cb = fin.clone();
            let avisar_cb = avisar.clone();
            let paso = (|| -> windows::core::Result<()> {
                let wv: ICoreWebView2_16 = pw.controller().CoreWebView2()?.cast()?;
                let env: ICoreWebView2Environment6 = pw.environment().cast()?;
                let s = env.CreatePrintSettings()?;
                s.SetOrientation(COREWEBVIEW2_PRINT_ORIENTATION_PORTRAIT)?;
                s.SetScaleFactor(1.0)?;
                s.SetMarginTop(0.0)?;
                s.SetMarginBottom(0.0)?;
                s.SetMarginLeft(0.0)?;
                s.SetMarginRight(0.0)?;
                s.SetShouldPrintHeaderAndFooter(false)?;
                s.SetShouldPrintBackgrounds(true)?;
                let s2: ICoreWebView2PrintSettings2 = s.cast()?;
                if alto_px > 0.0 {
                    s.SetPageWidth(ANCHO_MM / 25.4)?;
                    s.SetPageHeight((alto_px + EXTRA_PX) / 96.0)?;
                    s2.SetMediaSize(COREWEBVIEW2_PRINT_MEDIA_SIZE_CUSTOM)?;
                } else {
                    s2.SetMediaSize(COREWEBVIEW2_PRINT_MEDIA_SIZE_DEFAULT)?;
                }
                s2.SetPrinterName(&HSTRING::from(nombre.as_str()))?;
                wv.Print(
                    &s,
                    &PrintCompletedHandler::create(Box::new(move |hr, estado| {
                        let r = match hr {
                            Err(e) => Err(format!("FALLO: {e}")),
                            Ok(()) if estado == COREWEBVIEW2_PRINT_STATUS_SUCCEEDED => Ok(()),
                            Ok(()) if estado == COREWEBVIEW2_PRINT_STATUS_PRINTER_UNAVAILABLE => Err("NO_ENCONTRADA".into()),
                            Ok(()) => Err("FALLO: la impresora no recibió el ticket".into()),
                        };
                        avisar_cb(&fin_cb, r);
                        Ok(())
                    })),
                )?;
                Ok(())
            })();
            if let Err(e) = paso {
                avisar(&fin, Err(format!("FALLO: {e}")));
            }
        }
        #[cfg(target_os = "macos")]
        unsafe {
            use objc2_app_kit::{NSPrintInfo, NSPrinter};
            use objc2_foundation::{NSSize, NSString};
            use objc2_web_kit::WKWebView;
            let wk: &WKWebView = &*(pw.inner() as *const WKWebView);
            let Some(impresora) = NSPrinter::printerWithName(&NSString::from_str(&nombre)) else {
                avisar(&fin, Err("NO_ENCONTRADA".into()));
                return;
            };
            let Some(ventana) = wk.window() else {
                avisar(&fin, Err("FALLO: la página no tiene ventana".into()));
                return;
            };
            let info = NSPrintInfo::new();
            info.setPrinter(&impresora);
            info.setTopMargin(0.0);
            info.setBottomMargin(0.0);
            info.setLeftMargin(0.0);
            info.setRightMargin(0.0);
            info.setHorizontallyCentered(false);
            info.setVerticallyCentered(false);
            if alto_px > 0.0 {
                // puntos: 72 por pulgada; la página mide en px de 96 por pulgada
                info.setPaperSize(NSSize::new(ANCHO_MM / 25.4 * 72.0, (alto_px + EXTRA_PX) * 0.75));
            }
            let op = wk.printOperationWithPrintInfo(&info);
            op.setShowsPrintPanel(false);
            op.setShowsProgressPanel(false);
            // Sin esto WKWebView puede sacar hojas en blanco: la vista de impresión necesita el tamaño de la página
            if let Some(v) = op.view() {
                v.setFrame(wk.frame());
            }
            op.runOperationModalForWindow_delegate_didRunSelector_contextInfo(&ventana, None, None, std::ptr::null_mut());
            avisar(&fin, Ok(()));
        }
    });
    if let Err(e) = r {
        avisar_error(&fin_error, Err(format!("FALLO: {e}")));
    }
}

/// Muestra el diálogo de imprimir con la vista previa (Mac). `nombre` = impresora sugerida ("" = la predeterminada).
fn imprimir_pagina_dialogo(webview: &tauri::Webview, nombre: String, alto_px: f64, fin: Fin) {
    let fin = Arc::new(Mutex::new(Some(fin)));
    let fin_error = fin.clone();
    let avisar = move |f: &Arc<Mutex<Option<Fin>>>, r: Result<(), String>| {
        if let Some(cb) = f.lock().ok().and_then(|mut g| g.take()) {
            cb(r);
        }
    };
    let avisar_error = avisar.clone();
    #[cfg(not(target_os = "macos"))]
    {
        let _ = (&nombre, alto_px);
        let r = webview.print().map_err(|e| format!("FALLO: {e}"));
        avisar(&fin, r);
        let _ = (&fin_error, &avisar_error);
    }
    #[cfg(target_os = "macos")]
    {
        let r = webview.with_webview(move |pw| unsafe {
            use objc2_app_kit::{NSPrintInfo, NSPrinter};
            use objc2_foundation::{NSSize, NSString};
            use objc2_web_kit::WKWebView;
            let wk: &WKWebView = &*(pw.inner() as *const WKWebView);
            let info = NSPrintInfo::new();
            if !nombre.is_empty() {
                if let Some(impresora) = NSPrinter::printerWithName(&NSString::from_str(&nombre)) {
                    info.setPrinter(&impresora);
                }
            }
            info.setTopMargin(0.0);
            info.setBottomMargin(0.0);
            info.setLeftMargin(0.0);
            info.setRightMargin(0.0);
            info.setHorizontallyCentered(false);
            info.setVerticallyCentered(false);
            if alto_px > 0.0 {
                info.setPaperSize(NSSize::new(ANCHO_MM / 25.4 * 72.0, (alto_px + EXTRA_PX) * 0.75));
            }
            let op = wk.printOperationWithPrintInfo(&info);
            op.setShowsPrintPanel(true);
            op.setShowsProgressPanel(true);
            if let Some(v) = op.view() {
                v.setFrame(wk.frame());
            }
            // Diálogo propio (no pegado a la ventana de impresión, que está fuera de la pantalla)
            let ok = op.runOperation();
            avisar(&fin, if ok { Ok(()) } else { Err("CANCELADO".into()) });
        });
        if let Err(e) = r {
            avisar_error(&fin_error, Err(format!("FALLO: {e}")));
        }
    }
}

/// Espera el aviso de la impresión (sin trabar la pantalla)
async fn esperar(rx: mpsc::Receiver<Result<(), String>>, segundos: u64) -> Result<(), String> {
    tauri::async_runtime::spawn_blocking(move || rx.recv_timeout(Duration::from_secs(segundos)).unwrap_or(Err("TIEMPO".into())))
        .await
        .unwrap_or(Err("TIEMPO".into()))
}

/// Corre en la ventana de impresión: espera el ticket y sus QR, mide el alto y avisa a la app
const LISTO_JS: &str = r#"(function () {
    if (window.top !== window || window.__nidoImp) return;
    window.__nidoImp = 1;
    function avisar(alto, ok) {
        try { window.__TAURI_INTERNALS__.invoke('imprimir_listo', { alto: alto, ok: ok }); } catch (e) {}
    }
    function listo() {
        var n = 0;
        (function intentar() {
            var falta = Array.prototype.some.call(document.images, function (i) {
                return (i.hasAttribute('data-qr') && !i.getAttribute('src')) || !i.complete;
            });
            if (falta && n++ < 25) { setTimeout(intentar, 150); return; }
            setTimeout(function () {
                var t = document.querySelector('.ticket-container');
                if (!t) { avisar(0, false); return; }
                // 22-dic-2026 (pedido de Erick: «sale inmensamente largo»): el alto del ticket, no el de la página: la
                // ventana mide 900 px y scrollHeight nunca bajaba de ahí. + 30 px = relleno de impresión (3 mm y 5 mm)
                avisar(Math.ceil(t.getBoundingClientRect().height) + 30, true);
            }, 150);
        })();
    }
    if (document.readyState === 'complete') listo(); else window.addEventListener('load', listo);
})();"#;

/// Abre `url` en una ventana de impresión fuera de la pantalla y espera a que el ticket salga
async fn imprimir_en_ventana(app: &AppHandle, url: WebviewUrl, dialogo: bool) -> Result<(), String> {
    let etiqueta = format!(
        "imp-{}",
        std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_millis()).unwrap_or(0)
    );
    let (tx, rx) = mpsc::channel();
    pendientes().lock().map_err(|e| e.to_string())?.insert(etiqueta.clone(), tx);
    if dialogo {
        con_dialogo().lock().map_err(|e| e.to_string())?.insert(etiqueta.clone());
    }
    let host = Url::parse(&crate::texto(&crate::base(), "servidor", ""))
        .ok()
        .and_then(|u| u.host_str().map(|h| h.to_string()))
        .unwrap_or_default();
    let creada = WebviewWindowBuilder::new(app, &etiqueta, url)
        .title("Imprimiendo ticket")
        .inner_size(420.0, 900.0)
        .position(-20000.0, -20000.0)
        .decorations(false)
        .skip_taskbar(true)
        .focused(false)
        .resizable(false)
        .initialization_script(LISTO_JS)
        .on_navigation(move |u| u.scheme() == "tauri" || u.host_str() == Some("tauri.localhost") || crate::es_interna(u, &host))
        .build();
    if let Err(e) = creada {
        pendientes().lock().ok().map(|mut p| p.remove(&etiqueta));
        con_dialogo().lock().ok().map(|mut d| d.remove(&etiqueta));
        return Err(format!("FALLO: {e}"));
    }
    // Con diálogo se espera a que la persona confirme (hasta 10 minutos)
    let r = esperar(rx, if dialogo { 600 } else { 45 }).await;
    pendientes().lock().ok().map(|mut p| p.remove(&etiqueta));
    con_dialogo().lock().ok().map(|mut d| d.remove(&etiqueta));
    if r.is_err() {
        if let Some(w) = app.get_webview_window(&etiqueta) {
            let _ = w.close();
        }
    }
    r
}

/// Dirección del ticket: solo del servidor de la app y sin ?print=1 (abriría la ventana de imprimir del propio ticket)
fn url_ticket(u: &str) -> Result<Url, String> {
    let mut u = Url::parse(u).map_err(|_| "FALLO: dirección del ticket no válida".to_string())?;
    let host = Url::parse(&crate::texto(&crate::base(), "servidor", ""))
        .ok()
        .and_then(|x| x.host_str().map(|h| h.to_string()))
        .unwrap_or_default();
    if !crate::es_interna(&u, &host) {
        return Err("FALLO: el ticket no es del servidor de la app".into());
    }
    let resto: Vec<(String, String)> = u.query_pairs().filter(|(k, _)| k != "print").map(|(k, v)| (k.into_owned(), v.into_owned())).collect();
    u.query_pairs_mut().clear().extend_pairs(resto);
    Ok(u)
}

/// Vista previa del ticket con el diálogo de imprimir del sistema (Mac), sin otra ventana visible.
/// La impresora de tickets escogida va sugerida si está instalada; si no, la predeterminada.
#[tauri::command]
pub async fn imprimir_ticket_vista(app: AppHandle, url: String) -> Result<(), String> {
    let u = url_ticket(&url)?;
    imprimir_en_ventana(&app, WebviewUrl::External(u), true).await
}

/// Imprime un ticket sin la ventana de imprimir.
/// - `url` (ticket de la web): se abre aparte y se imprime. Solo direcciones del servidor de la app.
/// - sin `url`: se imprime la página que lo pide (venta sin conexión); `alto` = alto del ticket en px.
#[tauri::command]
pub async fn imprimir_ticket(app: AppHandle, webview: tauri::Webview, url: Option<String>, alto: Option<f64>) -> Result<String, String> {
    let nombre = impresora_lista_para_usar(&app)?;
    match url.filter(|u| !u.trim().is_empty()) {
        Some(u) => {
            imprimir_en_ventana(&app, WebviewUrl::External(url_ticket(&u)?), false).await?;
        }
        None => {
            let (tx, rx) = mpsc::channel();
            if modo(&app) == "directo" {
                // Venta sin conexión (ui/venta.html): el ticket está en #ticket de esta misma ventana
                empezar_directo(&app, &webview, "#ticket", nombre.clone(), None, tx);
            } else {
                imprimir_pagina(&webview, nombre.clone(), alto.unwrap_or(0.0).max(0.0), Box::new(move |r| { let _ = tx.send(r); }));
            }
            esperar(rx, 45).await?;
        }
    }
    Ok(nombre)
}

/// Ticket de prueba (engranaje): sale en la impresora escogida
#[tauri::command]
pub async fn imprimir_prueba(app: AppHandle) -> Result<String, String> {
    let nombre = impresora_lista_para_usar(&app)?;
    imprimir_en_ventana(&app, WebviewUrl::App("prueba-ticket.html".into()), false).await?;
    Ok(nombre)
}

/// Lo llama la ventana de impresión cuando el ticket ya cargó (LISTO_JS). Solo las ventanas «imp-…».
#[tauri::command]
pub fn imprimir_listo(app: AppHandle, webview: tauri::Webview, alto: f64, ok: bool) -> Result<(), String> {
    let etiqueta = webview.label().to_string();
    if !etiqueta.starts_with("imp-") {
        return Err("No permitido".into());
    }
    let Some(tx) = pendientes().lock().ok().and_then(|p| p.get(&etiqueta).cloned()) else {
        return Ok(()); // ya terminó (o se recargó la página): no se imprime dos veces
    };
    pendientes().lock().ok().map(|mut p| p.remove(&etiqueta));
    let cerrar = {
        let app = app.clone();
        let etiqueta = etiqueta.clone();
        move |espera: u64| {
            std::thread::spawn(move || {
                std::thread::sleep(Duration::from_secs(espera));
                if let Some(w) = app.get_webview_window(&etiqueta) {
                    let _ = w.close();
                }
            });
        }
    };
    if !ok {
        let _ = tx.send(Err("NO_TICKET".into()));
        cerrar(0);
        return Ok(());
    }
    if con_dialogo().lock().map(|d| d.contains(&etiqueta)).unwrap_or(false) {
        // Vista previa (Mac): la impresora de tickets va sugerida; sin ella, la predeterminada del sistema
        let sugerida = impresora_lista_para_usar(&app).unwrap_or_default();
        imprimir_pagina_dialogo(
            &webview,
            sugerida,
            alto.max(0.0),
            Box::new(move |r| {
                let cancelado = r.is_err();
                let _ = tx.send(r);
                cerrar(if cancelado { 0 } else if cfg!(target_os = "macos") { 20 } else { 1 });
            }),
        );
        return Ok(());
    }
    let nombre = match impresora_lista_para_usar(&app) {
        Ok(n) => n,
        Err(e) => {
            let _ = tx.send(Err(e));
            cerrar(0);
            return Ok(());
        }
    };
    if modo(&app) == "directo" {
        // Sin driver: la ventana dibuja el ticket y manda los bytes ESC/POS (imprimir_crudo la cierra al terminar)
        empezar_directo(&app, &webview, ".ticket-container", nombre, Some(etiqueta.clone()), tx);
        return Ok(());
    }
    imprimir_pagina(
        &webview,
        nombre,
        alto.max(0.0),
        Box::new(move |r| {
            let _ = tx.send(r);
            // En Mac la impresión sigue un momento después de avisar: se espera antes de cerrar
            cerrar(if cfg!(target_os = "macos") { 20 } else { 1 });
        }),
    );
    Ok(())
}
