// Lightbox público (imagen por imagen): abre el original de cada imagen
// del contenido en un <dialog> modal, sin salir de la página. Solo se
// carga en post, convocatoria y página. Sin JavaScript —o sin soporte de
// <dialog>— queda el enlace directo al original que ya genera el
// saneador (<a href="<original>"><img …></a>).
(function () {
    if (!window.HTMLDialogElement || !("showModal" in HTMLDialogElement.prototype)) {
        return;
    }

    const EXTENSIONES_IMAGEN = /\.(?:jpe?g|png|gif|webp|avif|svg)$/i;

    function esImagen(href) {
        try {
            return EXTENSIONES_IMAGEN.test(new URL(href, window.location.href).pathname);
        } catch (error) {
            return false;
        }
    }

    let vista = null;

    function crearVista() {
        const dialogo = document.createElement("dialog");
        dialogo.className = "lightbox-dialog";
        dialogo.setAttribute("aria-label", "Imagen ampliada");

        const botonCerrar = document.createElement("button");
        botonCerrar.type = "button";
        botonCerrar.className = "lightbox-dialog__cerrar";
        botonCerrar.setAttribute("aria-label", "Cerrar");
        botonCerrar.textContent = "×";

        const imagen = document.createElement("img");
        imagen.className = "lightbox-dialog__imagen";
        imagen.alt = "";

        const pie = document.createElement("p");
        pie.className = "lightbox-dialog__pie";
        pie.hidden = true;

        dialogo.append(botonCerrar, imagen, pie);
        document.body.appendChild(dialogo);

        botonCerrar.addEventListener("click", function () {
            dialogo.close();
        });
        // Cierre con clic en el fondo: fuera de la imagen el clic cae
        // sobre el propio <dialog> (incluye su ::backdrop).
        dialogo.addEventListener("click", function (event) {
            if (event.target === dialogo) {
                dialogo.close();
            }
        });
        return { dialogo: dialogo, imagen: imagen, pie: pie };
    }

    document.querySelectorAll(".mensaje-rico").forEach(function (contenedor) {
        contenedor.classList.add("con-lightbox");
        contenedor.addEventListener("click", function (event) {
            // Respetar abrir en pestaña/ventana nueva (Ctrl, ⌘, Shift,
            // Alt o clic central): esos gestos no se interceptan.
            if (event.button !== 0 || event.metaKey || event.ctrlKey ||
                event.shiftKey || event.altKey) {
                return;
            }
            const miniatura = event.target.closest ? event.target.closest("img") : null;
            const enlace = miniatura ? miniatura.parentElement : null;
            if (!enlace || enlace.tagName !== "A") {
                return;
            }
            // Enlaces del autor a destinos que no son imagen: se dejan
            // trabajar normal (p. ej. tarjetas doc-tarjeta).
            if (!esImagen(enlace.href)) {
                return;
            }
            event.preventDefault();

            if (!vista) {
                vista = crearVista();
            }
            const figura = miniatura.closest("figure");
            const leyenda = figura ? figura.querySelector("figcaption") : null;
            const texto = (leyenda && leyenda.textContent.trim()) ||
                miniatura.getAttribute("alt") || "";

            vista.imagen.src = enlace.href;
            vista.imagen.alt = miniatura.getAttribute("alt") || "";
            vista.pie.textContent = texto;
            vista.pie.hidden = !texto;
            if (!vista.dialogo.open) {
                vista.dialogo.showModal();
            }
        });
    });
})();
