// Comportamiento compartido de las páginas públicas de CertiCSS:
// rotación del fondo del hero y menú del navbar (móvil + submenús).
(function () {
    // Rotación del fondo del hero: imagen actual -> denadoi-4a -> ...
    const capasHero = document.querySelectorAll(".hero-fondo__capa");
    if (capasHero.length > 1 && !window.matchMedia("(prefers-reduced-motion: reduce)").matches) {
        const INTERVALO_HERO_MS = 7000;
        let capaActiva = 0;
        setInterval(function () {
            capasHero[capaActiva].classList.remove("hero-fondo__capa--activa");
            capaActiva = (capaActiva + 1) % capasHero.length;
            capasHero[capaActiva].classList.add("hero-fondo__capa--activa");
        }, INTERVALO_HERO_MS);
    }

    // Menú móvil del navbar (se pliega bajo 1100px: la marca y 7 items no caben)
    const navbarToggle = document.querySelector(".css-navbar__toggle");
    const navbarNav = document.getElementById("css-navbar-nav");
    if (navbarToggle && navbarNav) {
        navbarToggle.addEventListener("click", function () {
            const abierto = navbarNav.classList.toggle("is-open");
            navbarToggle.setAttribute("aria-expanded", abierto ? "true" : "false");
            navbarToggle.setAttribute("aria-label", abierto ? "Cerrar menú" : "Abrir menú");
            if (!abierto) {
                // Al cerrar el menú, plegar también los submenús.
                navbarNav.querySelectorAll(".css-navbar__item--desplegable").forEach((item) => {
                    item.classList.remove("is-open");
                    item.querySelector("a").setAttribute("aria-expanded", "false");
                });
            }
        });

        // En móvil los items con submenú se abren al tocarlos; si el item ya
        // tiene enlace real, el segundo toque navega a su sección. En
        // escritorio el despliegue lo resuelve el CSS (:hover/:focus-within).
        navbarNav.querySelectorAll(".css-navbar__item--desplegable > a").forEach((trigger) => {
            trigger.addEventListener("click", function (event) {
                if (window.matchMedia("(min-width: 1100px)").matches) {
                    return;
                }
                const item = trigger.parentElement;
                const href = trigger.getAttribute("href");
                const yaAbierto = item.classList.contains("is-open");
                if (href === "#" || !yaAbierto) {
                    event.preventDefault();
                    const abierto = item.classList.toggle("is-open");
                    trigger.setAttribute("aria-expanded", abierto ? "true" : "false");
                }
            });
        });

        navbarNav.querySelectorAll("a").forEach((enlace) => {
            if (enlace.parentElement.classList.contains("css-navbar__item--desplegable")) {
                return; // ese enlace abre/cierra su submenú, no navega
            }
            enlace.addEventListener("click", function () {
                navbarNav.classList.remove("is-open");
                navbarToggle.setAttribute("aria-expanded", "false");
                navbarToggle.setAttribute("aria-label", "Abrir menú");
            });
        });
    }
})();

// Mini calendario de exámenes (aside de la convocatoria): se navega entre
// el mes en curso −3 y +6 (rango que ya trae el servidor en el JSON); los
// marcadores van solo sobre fechas de examen, con punto de color por estado
// y la lista textual del mes debajo para no depender solo del color.
(function () {
    const fuenteDatos = document.querySelector("[data-calendario-examenes]");
    if (!fuenteDatos) { return; }
    const contDias = document.querySelector("[data-cal-dias]");
    const tituloMes = document.querySelector("[data-cal-titulo]");
    const botonAnterior = document.querySelector("[data-cal-anterior]");
    const botonSiguiente = document.querySelector("[data-cal-siguiente]");
    const listaMes = document.querySelector("[data-cal-lista]");
    const vacioMes = document.querySelector("[data-cal-vacio]");
    if (!contDias || !tituloMes || !botonAnterior || !botonSiguiente || !listaMes || !vacioMes) { return; }

    let datos;
    try {
        datos = JSON.parse(fuenteDatos.textContent || "{}");
    } catch (e) {
        return;
    }
    const examenes = datos.examenes || [];
    const MESES = ["enero", "febrero", "marzo", "abril", "mayo", "junio",
        "julio", "agosto", "septiembre", "octubre", "noviembre", "diciembre"];
    const MESES_CORTOS = ["ene", "feb", "mar", "abr", "may", "jun",
        "jul", "ago", "sep", "oct", "nov", "dic"];
    const CLASE_ESTADO = {
        "Vigente": "vigente",
        "Por abrir": "por-abrir",
        "Archivado": "archivado",
        "Cerrada": "cerrada"
    };

    function partes(fecha) {
        return String(fecha || "").split("-").map(Number);
    }
    function indiceMes(anio, mes) {
        return anio * 12 + (mes - 1);
    }
    function isoConCeros(anio, mes, dia) {
        return anio + "-" + String(mes).padStart(2, "0") + "-" + String(dia).padStart(2, "0");
    }

    const hoy = partes(datos.hoy);
    const inicio = partes(datos.inicio);
    const fin = partes(datos.fin);
    if (hoy.length < 2 || inicio.length < 2 || fin.length < 2) { return; }
    const indiceMinimo = indiceMes(inicio[0], inicio[1]);
    const indiceMaximo = indiceMes(fin[0], fin[1]);
    let indiceVisible = indiceMes(hoy[0], hoy[1]);

    const porFecha = {};
    examenes.forEach(function (examen) {
        if (!porFecha[examen.fecha]) { porFecha[examen.fecha] = []; }
        porFecha[examen.fecha].push(examen);
    });

    function pintar() {
        const anio = Math.floor(indiceVisible / 12);
        const mes = (indiceVisible % 12) + 1;
        const nombreMes = MESES[mes - 1];
        tituloMes.textContent =
            nombreMes.charAt(0).toUpperCase() + nombreMes.slice(1) + " de " + anio;
        botonAnterior.disabled = indiceVisible <= indiceMinimo;
        botonSiguiente.disabled = indiceVisible >= indiceMaximo;

        contDias.innerHTML = "";
        // Semana iniciando en lunes: domingo=0 pasa a desplazamiento 6.
        const desplazamiento = (new Date(anio, mes - 1, 1).getDay() + 6) % 7;
        for (let i = 0; i < desplazamiento; i++) {
            const vacia = document.createElement("span");
            vacia.className = "calendario-dia calendario-dia--vacio";
            vacia.setAttribute("aria-hidden", "true");
            contDias.appendChild(vacia);
        }
        const diasDelMes = new Date(anio, mes, 0).getDate();
        for (let dia = 1; dia <= diasDelMes; dia++) {
            const fecha = isoConCeros(anio, mes, dia);
            const delDia = porFecha[fecha] || [];
            const celda = document.createElement("span");
            celda.className = "calendario-dia";
            celda.textContent = String(dia);
            if (fecha === datos.hoy) { celda.classList.add("calendario-dia--hoy"); }
            if (delDia.some(function (examen) { return examen.actual; })) {
                celda.classList.add("calendario-dia--actual");
            }
            if (delDia.length) {
                celda.setAttribute("aria-label",
                    dia + " de " + nombreMes + " de " + anio + ": " +
                    delDia.length + " examen(es)");
                const puntos = document.createElement("span");
                puntos.className = "calendario-puntos";
                puntos.setAttribute("aria-hidden", "true");
                delDia.slice(0, 3).forEach(function (examen) {
                    const punto = document.createElement("span");
                    punto.className = "calendario-punto calendario-punto--" +
                        (CLASE_ESTADO[examen.estado_derivado] || "vigente");
                    puntos.appendChild(punto);
                });
                celda.appendChild(puntos);
            }
            contDias.appendChild(celda);
        }

        const prefijoMes = anio + "-" + String(mes).padStart(2, "0");
        const delMes = examenes.filter(function (examen) {
            return examen.fecha.indexOf(prefijoMes) === 0;
        });
        listaMes.innerHTML = "";
        delMes.forEach(function (examen) {
            const f = partes(examen.fecha);
            const item = document.createElement("li");
            const meta = document.createElement("span");
            meta.className = "block text-xs text-gray-500 dark:text-neutral-400";
            meta.textContent = f[2] + " " + MESES_CORTOS[f[1] - 1] + " · " +
                examen.estado_derivado;
            const enlace = document.createElement("a");
            enlace.href = examen.url;
            enlace.className = "font-medium text-blue-600 hover:underline";
            enlace.textContent = examen.titulo +
                (examen.actual ? " (esta convocatoria)" : "");
            item.appendChild(meta);
            item.appendChild(enlace);
            listaMes.appendChild(item);
        });
        vacioMes.classList.toggle("hidden", delMes.length > 0);
    }

    botonAnterior.addEventListener("click", function () {
        if (indiceVisible > indiceMinimo) { indiceVisible -= 1; pintar(); }
    });
    botonSiguiente.addEventListener("click", function () {
        if (indiceVisible < indiceMaximo) { indiceVisible += 1; pintar(); }
    });
    pintar();
})();
