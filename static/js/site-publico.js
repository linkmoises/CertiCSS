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
