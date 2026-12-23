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

fn elegida(app: &AppHandle) -> String {
    ruta(app)
        .and_then(|r| std::fs::read_to_string(r).ok())
        .and_then(|t| serde_json::from_str::<Value>(&t).ok())
        .and_then(|v| v.get("ticket").and_then(|x| x.as_str()).map(|s| s.trim().to_string()))
        .unwrap_or_default()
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
    json!({ "impresoras": lista, "predeterminada": pred, "elegida": elegida(&app) })
}

/// Guarda la impresora de tickets de esta computadora («» = ninguna: vuelve la ventana de imprimir de siempre)
#[tauri::command]
pub fn impresora_guardar(app: AppHandle, nombre: String) -> Result<Value, String> {
    let nombre = nombre.trim().to_string();
    if !nombre.is_empty() && !impresoras().0.contains(&nombre) {
        return Err("Esa impresora no está instalada en esta computadora.".into());
    }
    let r = ruta(&app).ok_or("No se encontró la carpeta de la app")?;
    if let Some(d) = r.parent() {
        std::fs::create_dir_all(d).map_err(|e| e.to_string())?;
    }
    std::fs::write(&r, json!({ "ticket": nombre }).to_string()).map_err(|e| e.to_string())?;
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
            imprimir_pagina(&webview, nombre.clone(), alto.unwrap_or(0.0).max(0.0), Box::new(move |r| { let _ = tx.send(r); }));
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
