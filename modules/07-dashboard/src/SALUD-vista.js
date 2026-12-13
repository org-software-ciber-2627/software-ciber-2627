import { comprobarModulos } from "./SALUD-client.js";
import { validate } from "./auth-client.js";

const TIEMPO_REFRESCO = 30000;

function esc(t) {
  const d = document.createElement("div");
  d.textContent = t ?? "";
  return d.innerHTML;
}

function pintar(modulos) {
  document.getElementById("salud-body").innerHTML = modulos.map(m => `<tr>
      <td>${esc(m.nombre)}</td>
      <td><span class="sev ${m.disponible ? "up" : "down"}">${m.disponible ? "Disponible" : "No disponible"}</span></td>
      <td>${esc(m.hora.toLocaleTimeString())}</td>
    </tr>`).join("");
}

async function cargar() {
  pintar(await comprobarModulos());
}

async function iniciar() {
  const sesion = await validate();
  if (!sesion.valid || sesion.role !== "admin") return; // solo el admin ve la sección
  document.getElementById("salud").style.display = "block";
  cargar();
  setInterval(cargar, TIEMPO_REFRESCO);
}

iniciar();
