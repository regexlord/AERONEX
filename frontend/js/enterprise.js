
const AXEnterprise = (() => {
    "use strict";

    const words = {
        az: ["Idar\u0259etm\u0259 paneli", "S\u0259n\u0259dl\u0259r",
             "Komponentl\u0259r", "Hey\u0259t", "A\u00e7\u0131q sor\u011fular",
             "Kateqoriyalar", "S\u0259n\u0259d siyah\u0131s\u0131",
             "M\u00f6vcud deyil", "Y\u00fckl\u0259nir", "S\u0259n\u0259d kodu"],
        de: ["Kontrollzentrum", "Dokumente", "Komponenten",
             "Personal", "Offene Anfragen", "Kategorien",
             "Dokumentliste", "Nicht verf\u00fcgbar",
             "Wird geladen", "Dokumentcode"],
        en: ["Control Panel", "Technical Documents", "Components",
             "Personnel", "Open Requests", "Record Distribution",
             "Document List", "Not available", "Loading", "Document Code"],
        fr: ["Tableau de bord", "Documents techniques", "Composants",
             "Personnel", "Demandes ouvertes", "Cat\u00e9gories",
             "Liste des documents", "Non disponible",
             "Chargement", "Code document"],
        hr: ["Upravlja\u010dka plo\u010da", "Tehni\u010dki dokumenti",
             "Komponente", "Osoblje", "Otvoreni zahtjevi",
             "Kategorije", "Popis dokumenata", "Nije dostupno",
             "U\u010ditavanje", "Oznaka dokumenta"],
        pl: ["Panel sterowania", "Dokumenty techniczne", "Komponenty",
             "Personel", "Otwarte wnioski", "Kategorie",
             "Lista dokument\u00f3w", "Niedost\u0119pne",
             "\u0141adowanie", "Kod dokumentu"],
        ru: ["\u041f\u0430\u043d\u0435\u043b\u044c \u0443\u043f\u0440\u0430\u0432\u043b\u0435\u043d\u0438\u044f",
             "\u0414\u043e\u043a\u0443\u043c\u0435\u043d\u0442\u044b",
             "\u041a\u043e\u043c\u043f\u043e\u043d\u0435\u043d\u0442\u044b",
             "\u041f\u0435\u0440\u0441\u043e\u043d\u0430\u043b",
             "\u0417\u0430\u043f\u0440\u043e\u0441\u044b",
             "\u041a\u0430\u0442\u0435\u0433\u043e\u0440\u0438\u0438",
             "\u0421\u043f\u0438\u0441\u043e\u043a \u0434\u043e\u043a\u0443\u043c\u0435\u043d\u0442\u043e\u0432",
             "\u041d\u0435\u0434\u043e\u0441\u0442\u0443\u043f\u043d\u043e",
             "\u0417\u0430\u0433\u0440\u0443\u0437\u043a\u0430",
             "\u041a\u043e\u0434 \u0434\u043e\u043a\u0443\u043c\u0435\u043d\u0442\u0430"],
        tr: ["Kontrol Paneli", "Teknik Dok\u00fcmanlar",
             "Komponentler", "Personel", "A\u00e7\u0131k Talepler",
             "Kay\u0131t Da\u011f\u0131l\u0131m\u0131",
             "Dok\u00fcman Listesi", "Kullan\u0131lam\u0131yor",
             "Y\u00fckleniyor", "Dok\u00fcman Kodu"]
    };

    const icons = {
        dashboard: '<rect x="3" y="3" width="7" height="7"/><rect x="14" y="3" width="7" height="7"/><rect x="3" y="14" width="7" height="7"/><rect x="14" y="14" width="7" height="7"/>',
        docs: '<path d="M5 3h10l4 4v14H5z M14 3v5h5 M8 12h8 M8 16h8"/>',
        catalog: '<path d="M3 5h8v15H3z M13 5h8v15h-8z"/>',
        image: '<rect x="3" y="4" width="18" height="16" rx="2"/><circle cx="8" cy="9" r="2"/><path d="m4 18 6-6 4 4 3-3 4 4"/>',
        aircraft: '<path d="m12 2 2 8 8 5v2l-8-2-1 5 2 2H9l2-2-1-5-8 2v-2l8-5z"/>',
        component: '<path d="m12 2 9 5v10l-9 5-9-5V7z M3 7l9 5 9-5 M12 12v10"/>',
        manage: '<path d="M4 6h16 M4 12h16 M4 18h16"/><circle cx="8" cy="6" r="2"/><circle cx="15" cy="12" r="2"/><circle cx="10" cy="18" r="2"/>',
        users: '<circle cx="9" cy="7" r="4"/><path d="M2 21v-3a7 7 0 0 1 14 0v3 M17 3a4 4 0 0 1 0 8 M18 14a5 5 0 0 1 4 5v2"/>',
        audit: '<path d="m12 2 9 4v6c0 5-5 8-9 10-4-2-9-5-9-10V6z M7 12l3 3 7-7"/>'
    };

    function pack() {
        return words[$("language").value] || words.en;
    }

    function navLabel(button, label) {
        const ns = "http://www.w3.org/2000/svg";
        const icon = document.createElementNS(ns, "svg");

        icon.setAttribute("viewBox", "0 0 24 24");
        icon.setAttribute("fill", "none");
        icon.setAttribute("stroke-width", "1.6");
        icon.setAttribute("stroke-linecap", "round");
        icon.setAttribute("stroke-linejoin", "round");
        icon.setAttribute("aria-hidden", "true");

        icon.innerHTML = icons[button.dataset.page] || "";

        const span = document.createElement("span");
        span.textContent = label;

        button.replaceChildren(icon, span);
    }

    function sync() {
        $("ax-search-host").hidden = !user;

        if (!user) $("identity").textContent = "";

        document.querySelectorAll("[data-page]").forEach(button => {
            if (user && button.dataset.page === page) {
                button.setAttribute("aria-current", "page");
            } else {
                button.removeAttribute("aria-current");
            }
        });
    }

    function element(tag, className, value) {
        const node = document.createElement(tag);

        if (className) node.className = className;

        if (value !== undefined) {
            node.textContent = String(value);
        }

        return node;
    }

    function number(value) {
        return new Intl.NumberFormat(
            $("language").value
        ).format(value);
    }

    async function renderDashboard(container, ticket) {
        const actor = user;
        const l = pack();

        const alive = () =>
            user === actor &&
            !!user &&
            page === "dashboard" &&
            AXManagementHost.ticket() === ticket;

        container.replaceChildren();

        const hero = element("section", "ax-hero");

        hero.append(
            element("strong", "", "AERONEX ///"),
            element("p", "",
                "Enterprise Maintenance & Logistics System")
        );

        const cards = element("section", "ax-kpis");
        const values = [];

        for (const label of l.slice(1, 5)) {
            const card = element("div", "ax-kpi");
            const value = element("strong", "", "\u2014");

            card.append(element("small", "", label), value);
            cards.append(card);
            values.push(value);
        }

        const grid = element("section", "ax-dashboard-grid");
        const documents = element("section", "ax-dashboard-panel");
        const distribution = element("section", "ax-dashboard-panel");

        documents.append(element("h2", "", l[6]));
        distribution.append(element("h2", "", l[5]));

        const notice = element("p", "ax-dashboard-notice", l[8]);

        grid.append(documents, distribution);
        container.append(hero, cards, notice, grid);

        values[2].textContent = "\u2014";
        values[2].title = l[7];
        values[3].textContent = "\u2014";
        values[3].title = l[7];

        try {
            const rows = await api("records");

            if (!alive()) return;

            if (!Array.isArray(rows)) {
                throw new Error("Invalid record response");
            }

            const docs = rows.filter(r => r.kind === "document");
            const components = rows.filter(r => r.kind === "component");

            values[0].textContent = number(docs.length);
            values[1].textContent = number(components.length);

            notice.remove();

            const categories = [
                ["topic", 26],
                ["document", 6],
                ["catalog", 7],
                ["image", 8],
                ["aircraft", 9],
                ["component", 10]
            ];

            for (const [kind, label] of categories) {
                const count = rows.filter(r => r.kind === kind).length;

                const row = element("div", "ax-distribution-row");
                const title = element("div", "ax-distribution-label");

                title.append(
                    element("span", "", t(label)),
                    element("span", "", number(count))
                );

                const track = element("div", "ax-distribution-track");
                const fill = element("div", "ax-distribution-fill");

                fill.style.width = (
                    rows.length ? count / rows.length * 100 : 0
                ) + "%";

                track.append(fill);
                row.append(title, track);
                distribution.append(row);
            }

            const table = element("table");
            const head = element("thead");
            const header = element("tr");

            header.append(
                element("th", "", l[9]),
                element("th", "", t(14))
            );

            head.append(header);

            const body = element("tbody");

            for (const record of docs.slice(0, 8)) {
                const row = element("tr");

                row.append(
                    element("td", "", record.code || ""),
                    element("td", "", record.title || "")
                );

                body.append(row);
            }

            table.append(head, body);
            documents.append(table);

            if (!docs.length) {
                documents.append(
                    element("p", "ax-dashboard-notice", "\u2014")
                );
            }

            const open = element("button", "", t(6));
            open.type = "button";

            open.addEventListener("click", () => {
                if (!alive()) return;

                document.querySelector(
                    '[data-page="docs"]'
                ).click();
            });

            documents.append(open);

        } catch (error) {
            if (!alive()) return;

            notice.textContent = t(24);
            values[0].textContent = "\u2014";
            values[1].textContent = "\u2014";
        }
    }

    document.addEventListener("keydown", event => {
        if (
            user &&
            (event.ctrlKey || event.metaKey) &&
            event.key.toLowerCase() === "k"
        ) {
            event.preventDefault();
            $("search").focus();
        }
    });

    return Object.freeze({
        label: () => pack()[0],
        navLabel,
        sync,
        renderDashboard
    });
})();
