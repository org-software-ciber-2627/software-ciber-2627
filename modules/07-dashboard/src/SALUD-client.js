const MODULOS = [
    { nombre: "1 · Identidad y secretos", url: "/api/salud/identidad" },
    { nombre: "2 · IDS", url: "/api/salud/ids" },
    { nombre: "3 · Honeypot", url: "/api/salud/honeypot" },
    { nombre: "4 · Escáner", url: "/api/salud/escaner" },
    { nombre: "5 · SIEM", url: "/api/salud/siem" },
    { nombre: "6 · SOAR", url: "/api/salud/soar" },
    { nombre: "7 · Panel de control", url: "/health" },
    { nombre: "8 · Pentesting externo", url: "/api/salud/pentesting" }
];

// Un módulo está disponible solo si /health responde HTTP 200.
async function comprobar(modulo) {
    let disponible = false;
    try {
        const r = await fetch(modulo.url, { cache: "no-store", signal: AbortSignal.timeout(4000) });
        disponible = r.status === 200;
    } catch {
        disponible = false;
    }
    return { nombre: modulo.nombre, disponible, hora: new Date() };
}

export function comprobarModulos() {
    return Promise.all(MODULOS.map(comprobar));
}
