// Agenda del tablero: calendario mensual navegable sin limites de año
// (enero-diciembre de cada año) a ancho completo del contenedor. Marca las
// convocatorias publicadas en su fecha de examen y las actividades de la
// unidad ejecutora del usuario como etiquetas con el titulo truncado dentro
// de cada día (color por estado / por modalidad). Las listas del mes van
// debajo del calendario para no depender solo del color.
(function () {
    const fuenteDatos = document.querySelector("[data-agenda-datos]");
    if (!fuenteDatos) { return; }
    const contDias = document.querySelector("[data-ag-dias]");
    const tituloMes = document.querySelector("[data-ag-titulo]");
    const botonAnterior = document.querySelector("[data-ag-anterior]");
    const botonSiguiente = document.querySelector("[data-ag-siguiente]");
    const botonHoy = document.querySelector("[data-ag-hoy]");
    const listaConvs = document.querySelector("[data-ag-lista-convocatorias]");
    const listaActs = document.querySelector("[data-ag-lista-actividades]");
    const listaReuniones = document.querySelector("[data-ag-lista-reuniones]");
    const vacioConvs = document.querySelector("[data-ag-vacio-convocatorias]");
    const vacioActs = document.querySelector("[data-ag-vacio-actividades]");
    const vacioReuniones = document.querySelector("[data-ag-vacio-reuniones]");
    if (!contDias || !tituloMes || !botonAnterior || !botonSiguiente) { return; }

    let datos;
    try {
        datos = JSON.parse(fuenteDatos.textContent || "{}");
    } catch (e) {
        return;
    }
    const convocatorias = datos.convocatorias || [];
    const actividades = datos.actividades || [];
    const reuniones = datos.reuniones || [];
    const MESES = ["enero", "febrero", "marzo", "abril", "mayo", "junio",
        "julio", "agosto", "septiembre", "octubre", "noviembre", "diciembre"];
    const MESES_CORTOS = ["ene", "feb", "mar", "abr", "may", "jun",
        "jul", "ago", "sep", "oct", "nov", "dic"];
    const CLASE_ESTADO = {
        "Vigente": "vigente",
        "Por abrir": "por-abrir",
        "Archivado": "archivado",
        "Cerrada": "cerrada",
        "Borrador": "borrador"
    };
    const CLASE_MODALIDAD = {
        "Presencial": "presencial",
        "Híbrida": "hibrida",
        "Virtual sincrónica": "virtual"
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
    function etiquetaFecha(fecha) {
        const f = partes(fecha);
        return f[2] + " " + MESES_CORTOS[f[1] - 1];
    }

    const hoy = partes(datos.hoy);
    if (hoy.length < 2) { return; }
    const indiceHoy = indiceMes(hoy[0], hoy[1]);
    let indiceVisible = indiceHoy;

    const convsPorFecha = {};
    convocatorias.forEach(function (conv) {
        if (!convsPorFecha[conv.fecha]) { convsPorFecha[conv.fecha] = []; }
        convsPorFecha[conv.fecha].push(conv);
    });
    const actsPorFecha = {};
    actividades.forEach(function (act) {
        (act.fechas || [act.fecha_inicio]).forEach(function (fecha) {
            if (!actsPorFecha[fecha]) { actsPorFecha[fecha] = []; }
            actsPorFecha[fecha].push(act);
        });
    });
    const reunionesPorFecha = {};
    reuniones.forEach(function (reunion) {
        (reunion.fechas || [reunion.fecha]).forEach(function (fecha) {
            if (!reunionesPorFecha[fecha]) { reunionesPorFecha[fecha] = []; }
            reunionesPorFecha[fecha].push(reunion);
        });
    });

    function pintarLista(ul, items, textoMeta, textoEnlace, nuevaPestana) {
        if (!ul) { return; }
        ul.innerHTML = "";
        items.forEach(function (item) {
            const li = document.createElement("li");
            const meta = document.createElement("span");
            meta.className = "block text-xs text-gray-500 dark:text-neutral-400";
            meta.textContent = textoMeta(item);
            const enlace = document.createElement("a");
            enlace.href = item.url;
            enlace.className = "font-medium text-blue-600 hover:underline dark:text-blue-400";
            if (nuevaPestana !== false) {
                enlace.target = "_blank";
                enlace.rel = "noopener noreferrer";
            }
            enlace.textContent = textoEnlace(item);
            li.appendChild(meta);
            li.appendChild(enlace);
            ul.appendChild(li);
        });
    }

    function pintar() {
        const anio = Math.floor(indiceVisible / 12);
        const mes = (indiceVisible % 12) + 1;
        const nombreMes = MESES[mes - 1];
        tituloMes.textContent =
            nombreMes.charAt(0).toUpperCase() + nombreMes.slice(1) + " de " + anio;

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
            const convsDelDia = convsPorFecha[fecha] || [];
            const actsDelDia = actsPorFecha[fecha] || [];
            const reunionesDelDia = reunionesPorFecha[fecha] || [];
            const celda = document.createElement("div");
            celda.className = "calendario-dia agenda-dia";
            if (fecha === datos.hoy) { celda.classList.add("calendario-dia--hoy"); }

            const numero = document.createElement("span");
            numero.className = "agenda-dia-numero";
            numero.textContent = String(dia);
            celda.appendChild(numero);

            convsDelDia.slice(0, 2).forEach(function (conv) {
                const etiqueta = document.createElement("span");
                etiqueta.className = "agenda-convocatoria agenda-convocatoria--" +
                    (CLASE_ESTADO[conv.estado_derivado] || "vigente");
                etiqueta.textContent = conv.titulo;
                etiqueta.title = conv.titulo + " · " + conv.estado_derivado;
                celda.appendChild(etiqueta);
            });
            if (convsDelDia.length > 2) {
                const masConvs = document.createElement("span");
                masConvs.className = "agenda-mas";
                masConvs.textContent = "+" + (convsDelDia.length - 2) + " convocatoria(s)";
                celda.appendChild(masConvs);
            }

            actsDelDia.slice(0, 2).forEach(function (act) {
                const etiqueta = document.createElement("span");
                etiqueta.className = "agenda-actividad agenda-actividad--" +
                    (act.borrador ? "borrador"
                        : (CLASE_MODALIDAD[act.modalidad] || "presencial"));
                etiqueta.textContent = act.nombre;
                etiqueta.title = act.nombre + " · " + act.modalidad +
                    (act.borrador ? " · Borrador" : "");
                celda.appendChild(etiqueta);
            });
            if (actsDelDia.length > 2) {
                const mas = document.createElement("span");
                mas.className = "agenda-mas";
                mas.textContent = "+" + (actsDelDia.length - 2) + " más";
                celda.appendChild(mas);
            }

            reunionesDelDia.slice(0, 2).forEach(function (reunion) {
                const etiqueta = document.createElement("span");
                etiqueta.className = "agenda-reunion-interna";
                etiqueta.textContent = reunion.titulo;
                etiqueta.title = reunion.titulo + " · " + reunion.hora_inicio +
                    "–" + reunion.hora_fin + " · Reunión interna" +
                    (reunion.lugar ? " · " + reunion.lugar : "");
                celda.appendChild(etiqueta);
            });
            if (reunionesDelDia.length > 2) {
                const masReuniones = document.createElement("span");
                masReuniones.className = "agenda-mas";
                masReuniones.textContent = "+" + (reunionesDelDia.length - 2) + " reunión(es) interna(s)";
                celda.appendChild(masReuniones);
            }

            if (convsDelDia.length || actsDelDia.length || reunionesDelDia.length) {
                celda.setAttribute("aria-label",
                    dia + " de " + nombreMes + " de " + anio + ": " +
                    convsDelDia.length + " convocatoria(s), " +
                    actsDelDia.length + " actividad(es), " +
                    reunionesDelDia.length + " reunión(es) interna(s)");
            }
            contDias.appendChild(celda);
        }

        const prefijoMes = anio + "-" + String(mes).padStart(2, "0");
        const convsDelMes = convocatorias.filter(function (conv) {
            return conv.fecha.indexOf(prefijoMes) === 0;
        });
        const actsDelMes = actividades.filter(function (act) {
            return (act.fechas || []).some(function (fecha) {
                return fecha.indexOf(prefijoMes) === 0;
            });
        });
        const reunionesDelMes = reuniones.filter(function (reunion) {
            return (reunion.fechas || []).some(function (fecha) {
                return fecha.indexOf(prefijoMes) === 0;
            });
        });

        pintarLista(listaConvs, convsDelMes, function (conv) {
            return etiquetaFecha(conv.fecha) + " · " + conv.estado_derivado;
        }, function (conv) {
            return conv.titulo;
        });
        pintarLista(listaActs, actsDelMes, function (act) {
            let texto = etiquetaFecha(act.fecha_inicio);
            if (act.fecha_fin && act.fecha_fin !== act.fecha_inicio) {
                texto += " – " + etiquetaFecha(act.fecha_fin);
            }
            return texto + " · " + act.modalidad + (act.borrador ? " · Borrador" : "");
        }, function (act) {
            return act.nombre;
        });
        pintarLista(listaReuniones, reunionesDelMes, function (reunion) {
            let texto = etiquetaFecha(reunion.fecha) + " · " +
                reunion.hora_inicio + "–" + reunion.hora_fin + " · " + reunion.tipo;
            if (reunion.recurrente) { texto += " · Recurrente"; }
            if (reunion.lugar) { texto += " · " + reunion.lugar; }
            return texto;
        }, function (reunion) {
            return reunion.titulo;
        }, false);

        if (vacioConvs) { vacioConvs.classList.toggle("hidden", convsDelMes.length > 0); }
        if (vacioActs) { vacioActs.classList.toggle("hidden", actsDelMes.length > 0); }
        if (vacioReuniones) { vacioReuniones.classList.toggle("hidden", reunionesDelMes.length > 0); }

        const conteoConvs = document.querySelector("[data-ag-count-convocatorias]");
        const conteoActs = document.querySelector("[data-ag-count-actividades]");
        const conteoReuniones = document.querySelector("[data-ag-count-reuniones]");
        if (conteoConvs) { conteoConvs.textContent = String(convsDelMes.length); }
        if (conteoActs) { conteoActs.textContent = String(actsDelMes.length); }
        if (conteoReuniones) { conteoReuniones.textContent = String(reunionesDelMes.length); }
    }

    botonAnterior.addEventListener("click", function () {
        indiceVisible -= 1;
        pintar();
    });
    botonSiguiente.addEventListener("click", function () {
        indiceVisible += 1;
        pintar();
    });
    if (botonHoy) {
        botonHoy.addEventListener("click", function () {
            indiceVisible = indiceHoy;
            pintar();
        });
    }
    pintar();
})();
