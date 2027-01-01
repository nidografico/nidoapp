// Corre al inicio de cada página dentro de la app (también las del servidor)
(function () {
    if (window.__nidoAppIniciada) return;
    window.__nidoAppIniciada = true;
    // El panel lo usa para saber que está dentro de la app (impresión, descargas, enlaces). config: 2 = ventana de configuración
    // pública (comando abrir_config, la abre «Ajustes» de la pantalla «Sin conexión»). 9-dic-2026: ya no hay engranaje en el panel.
    // android: true en la app de teléfono.
    var android = /Android/i.test(navigator.userAgent);
    window.NIDO_APP = { version: '__VERSION__', mac: !android && navigator.userAgent.indexOf('Mac') !== -1, android: android, config: android ? 0 : 2 };
    // 20-dic-2026 (decisión de Erick): el servidor sabe que la página está dentro de la app de PC (la certificación DGII
    // solo se abrirá desde aquí). Va en una cookie porque el servidor no ve window.NIDO_APP.
    try {
        document.cookie = 'nido_app=' + (android ? 'movil' : 'escritorio') + '; path=/; max-age=31536000; SameSite=Lax'
            + (location.protocol === 'https:' ? '; Secure' : '');
    } catch (e) {}
    function invocar(cmd, args) {
        try { return window.__TAURI_INTERNALS__.invoke(cmd, args || {}); } catch (e) { return Promise.reject(e); }
    }
    // 22-nov-2026: asistente local (Ollama en esta computadora). Lo usa el agente del panel (app/sistema/agente-widget.php).
    if (!android) {
        window.NIDO_APP.ia = 1;
        window.nidoIa = {
            estado: function () { return invocar('ia_estado'); },
            chat: function (cuerpo) { return invocar('ia_chat', { cuerpo: cuerpo }); },
            configurar: function () { return invocar('abrir_asistente'); }
        };
    }
    // 24-nov-2026: si la pantalla anti-robots del hosting («Espere mientras se verifica su solicitud…») no avanza en 25 s,
    // se explica qué pasa y se ofrece reintentar (antes se quedaba cargando sin decir nada)
    (function () {
        function revisar() {
            var t = ((document.title || '') + ' ' + (document.body ? document.body.innerText.slice(0, 400) : '')).toLowerCase();
            if (!/verifica su solicitud|verifying your request|checking your browser|verificando|just a moment/.test(t)) return;
            setTimeout(function () {
                var t2 = ((document.title || '') + ' ' + (document.body ? document.body.innerText.slice(0, 400) : '')).toLowerCase();
                if (!/verifica su solicitud|verifying your request|checking your browser|verificando|just a moment/.test(t2) || document.getElementById('nidoVerifica')) return;
                var d = document.createElement('div');
                d.id = 'nidoVerifica';
                d.setAttribute('style', 'position:fixed;left:50%;bottom:24px;transform:translateX(-50%);z-index:2147483647;max-width:min(520px,calc(100vw - 32px));'
                    + 'padding:16px 18px;border-radius:14px;background:#111;color:#f2f4f7;font:14px/1.5 system-ui,-apple-system,sans-serif;box-shadow:0 18px 40px rgba(0,0,0,.45);text-align:left');
                d.innerHTML = '<strong style="display:block;margin-bottom:4px">La protección del hosting está revisando esta conexión</strong>'
                    + 'Si no avanza, el firewall del hosting puede estar frenando la red de esta computadora (por ejemplo, después de muchas consultas seguidas). '
                    + 'Espera unos minutos y reintenta, prueba con otra red, o pide a tu hosting que permita esta IP.'
                    + '<div style="margin-top:12px;text-align:right"><button type="button" style="font:600 13px system-ui;padding:8px 14px;border-radius:9px;border:0;background:#f2f4f7;color:#111;cursor:pointer">Reintentar</button></div>';
                d.querySelector('button').addEventListener('click', function () { location.reload(); });
                document.body.appendChild(d);
            }, 25000);
        }
        if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', revisar); else revisar();
    })();
    // 22-nov-2026 (pedido de Erick): aviso al terminar cada descarga con la carpeta donde quedó (lo llama lib.rs → on_download)
    window.nidoDescargaLista = function (ruta, ok) {
        var nombre = String(ruta || '').split(/[\\/]/).pop();
        var titulo = ok ? 'Descarga lista' : 'La descarga no se completó';
        var texto = ok ? (nombre ? nombre + ' se guardó en:' : 'El archivo se guardó en:') : 'Intenta otra vez.';
        if (typeof window.showEstiloAlerta === 'function') {
            window.showEstiloAlerta({
                variant: ok ? 'success' : 'error', icon: ok ? 'bi-download' : 'bi-x-circle', title: titulo, message: texto,
                bodyHtml: ok && ruta ? '<p style="margin:8px 0 0;padding:10px 12px;border-radius:12px;background:rgba(127,127,127,.12);font:13px ui-monospace,Menlo,monospace;word-break:break-all;text-align:left">'
                    + String(ruta).replace(/[&<>]/g, function (c) { return { '&': '&amp;', '<': '&lt;', '>': '&gt;' }[c]; }) + '</p>' : '',
                confirmText: ok && !android ? 'Abrir carpeta' : 'Listo',
                secondaryText: ok && !android ? 'Cerrar' : '',
                onConfirm: function () { if (ok && !android) invocar('abrir_descargas').catch(function () {}); }
            });
        } else {
            window.alert(titulo + '\n' + texto + (ok && ruta ? '\n' + ruta : ''));
        }
    };
    // Mac: WKWebView no imprime con window.print(); se abre el diálogo nativo
    if (window.NIDO_APP.mac) {
        window.print = function () { invocar('imprimir').catch(function () {}); };
    }
    // 22-dic-2026 (pedido de Erick): ticket directo a la impresora POS, sin la ventana de imprimir (src/impresora.rs).
    // La impresora se escoge una vez en el engranaje; si falta, la página abre la ventana de imprimir de siempre.
    if (!android) {
        window.NIDO_APP.ticket = 1;
        window.nidoTicket = {
            imprimir: function (url) { return invocar('imprimir_ticket', { url: url || null, alto: null }); },
            // 23-dic-2026: vista previa con el diálogo del sistema (Mac: el marco oculto imprimía directo sin preguntar)
            vista: function (url) { return invocar('imprimir_ticket_vista', { url: url }); },
            // 23-dic-2026: { modo: «directo» (sin driver) | «driver», papel: 80 | 58, impresora: ¿hay una escogida e instalada? }
            modo: function () { return invocar('impresora_modo'); },
            ajustes: function () { return invocar('abrir_config'); }
        };
    }
    // Pestañas nuevas: del mismo servidor → otra ventana de la app; de otros sitios → navegador normal
    var abrirOriginal = window.open;
    window.open = function (url) {
        if (!url || url === 'about:blank') return abrirOriginal ? abrirOriginal.apply(window, arguments) : null;
        var destino;
        try { destino = new URL(url, location.href).href; } catch (e) { return null; }
        invocar('abrir_enlace', { url: destino }).catch(function () { location.href = destino; });
        return null;
    };
    // 21-dic-2026 (Erick: «imprimir factura sale 2 veces»): se escucha al final (no en captura) y solo si la página no
    // manejó el clic. Antes se abría aquí y otra vez en el código del botón (Imprimir de la venta: dos ventanas).
    document.addEventListener('click', function (e) {
        if (e.defaultPrevented) return;
        var a = e.target && e.target.closest ? e.target.closest('a[target="_blank"]') : null;
        if (!a || a.hasAttribute('download') || !a.href || a.href.indexOf('javascript:') === 0) return;
        e.preventDefault();
        window.open(a.href);
    });
    // 9-dic-2026: se quitó el botón «← Volver» de las pantallas sueltas (pedido de Erick): el panel ya es la raíz de los archivos.
    // F9-04 (21-dic-2026): si se cae la conexión con el servidor estando en el panel, aviso con «Vender sin conexión»
    // (la ventana local de venta). Solo en computadora y en páginas del servidor; se quita sola al volver la conexión.
    if (!android && /^https?:$/.test(location.protocol) && window.top === window) {
        (function () {
            var caja = null, fallos = 0;
            // 28-dic-2026 (pedido de Erick): sin internet se dice si esta PC sigue vendiendo (contingencia, con e-NCF reservados)
            // o queda bloqueada (sin comprobantes). El panel (offline-puente.js) pone su propio aviso: entonces aquí no se pone nada.
            function mostrar(sin) {
                if (!sin) { if (caja) caja.hidden = true; return; }
                try { if (window.OfflinePuente && window.OfflinePuente.contingencia) { if (caja) caja.hidden = true; return; } } catch (e) {}
                // 1-ene-2027: offline_empresas solo responde a la ventana de venta; aquí siempre salía «bloqueada»
                invocar('offline_contingencia').catch(function () { return null; }).then(function (n) {
                    var e32 = Number(n && n.e32) || 0, e31 = Number(n && n.e31) || 0;
                    var sigue = e32 + e31 > 0;
                    if (!caja) {
                        caja = document.createElement('div');
                        caja.setAttribute('role', 'alert');
                        caja.setAttribute('data-nido-cont', '');
                        (document.body || document.documentElement).appendChild(caja);
                    }
                    caja.setAttribute('style', 'position:fixed;left:50%;top:14px;transform:translateX(-50%);z-index:2147483647;display:flex;gap:12px;align-items:center;flex-wrap:wrap;'
                        + 'width:min(720px,calc(100vw - 24px));box-sizing:border-box;padding:12px 14px;border-radius:12px;background:' + (sigue ? '#b54708' : '#b42318')
                        + ';color:#fff;font:14px/1.45 system-ui,-apple-system,sans-serif;box-shadow:0 10px 30px rgba(0,0,0,.35)');
                    caja.innerHTML = sigue
                        ? '<span style="flex:1 1 240px"><b style="display:block">SIN INTERNET · MODO CONTINGENCIA</b>Esta computadora sí puede seguir vendiendo: quedan '
                            + e32 + ' e-NCF de consumo' + (e31 ? ' y ' + e31 + ' de crédito fiscal' : '') + '.</span>'
                            + '<button type="button" style="font:700 13px system-ui;padding:9px 14px;border-radius:9px;border:0;background:#fff;color:#93370d;cursor:pointer">Vender en contingencia</button>'
                        : '<span><b style="display:block">SIN INTERNET · COMPUTADORA BLOQUEADA</b>Esta computadora no tiene comprobantes para vender sin internet. '
                            + 'Vende en una que diga «Modo contingencia» o espera a que vuelva el internet.</span>';
                    var btn = caja.querySelector('button');
                    if (btn) btn.addEventListener('click', function () { invocar('abrir_venta_offline').catch(function () {}); });
                    caja.hidden = false;
                });
            }
            function probar() {
                var ctrl = window.AbortController ? new AbortController() : null;
                var corte = setTimeout(function () { if (ctrl) ctrl.abort(); }, 8000);
                fetch(location.origin + '/app/assets/conexion.txt', { method: 'HEAD', mode: 'no-cors', cache: 'no-store', signal: ctrl ? ctrl.signal : undefined })
                    .then(function () { fallos = 0; mostrar(false); })
                    .catch(function () { fallos++; if (fallos >= 2 || !navigator.onLine) mostrar(true); })
                    .finally(function () { clearTimeout(corte); });
            }
            window.addEventListener('offline', function () { mostrar(true); });
            window.addEventListener('online', function () { fallos = 0; probar(); });
            // 1-ene-2027: el panel ya lo comprueba (offline-puente.js) y una ventana de imprimir no lo necesita
            setInterval(function () {
                if (!caja && ((window.OfflinePuente && window.OfflinePuente.contingencia) || /\/imprimir-/.test(location.pathname))) return;
                if (!document.hidden || !navigator.onLine) probar();
            }, 60000);
        })();
    }
})();
