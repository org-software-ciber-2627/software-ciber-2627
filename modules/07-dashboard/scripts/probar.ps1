# =============================================================================
# PRUEBA CONJUNTA DEL DASHBOARD (Windows, PowerShell 5.1 o superior)
# Equivale a probar.sh.
#
# Que hace, en resumen:
#   1. Comprueba que Docker esta disponible.
#   2. Arranca el Dashboard con docker compose (junto con los modulos de los que depende).
#   3. Si ya estan en la rama, arranca tambien los mocks de SOAR y Escaner.
#   4. Espera a que respondan y lanza una serie de comprobaciones (OK / FALLO).
#   5. Al terminar para y borra todo lo que ha arrancado, aunque algo falle.
#
# Garantias: no modifica tu .env, no cambia de rama y no sube nada a GitHub.
#
# NOTA: el texto va sin tildes a proposito. PowerShell 5.1 lee mal los .ps1 sin BOM que
# contienen caracteres no ASCII.
#
# Requisitos: Docker Desktop abierto.
# Uso (desde cualquier carpeta del clon):
#   powershell -ExecutionPolicy Bypass -File modules\07-dashboard\scripts\probar.ps1 [opciones]
#
# Opciones (ver "probar.ps1 -h"):
#   -s  no reconstruir las imagenes (demo rapida)      -m  dejar todo levantado al terminar
#   -c  solo comprobar lo que ya esta corriendo        -p  parar lo que dejo -m
#   -n  sin los mocks de SOAR y Escaner                -h  ayuda
# =============================================================================

# Opciones. Cada una es un "switch" (presente = activada). Los alias permiten la forma corta:
# -s equivale a -SinBuild, -m a -Mantener, etc. Una opcion desconocida la rechaza PowerShell.
param(
    [Alias('s')][switch]$SinBuild,
    [Alias('m')][switch]$Mantener,
    [Alias('c')][switch]$SoloComprobar,
    [Alias('p')][switch]$Parar,
    [Alias('n')][switch]$SinMocks,
    [Alias('h')][switch]$Ayuda
)

# --- Ayuda ----------------------------------------------------------------------------------
function Show-Uso {
    @'
Uso: powershell -ExecutionPolicy Bypass -File modules\07-dashboard\scripts\probar.ps1 [opciones]

Sin opciones: construye (con la cache de Docker), arranca, comprueba y limpia al terminar.

  -s, -SinBuild        No reconstruye: usa las imagenes que ya existen (solo construye las que falten).
                       Aviso: tras un "git pull" con cambios, ejecuta antes SIN opciones; si no, puedes
                       probar una imagen antigua y obtener un OK que no corresponde.
  -m, -Mantener        Al terminar no para nada: deja todo levantado y no espera a Enter.
  -c, -SoloComprobar   No arranca ni construye nada: solo ejecuta las comprobaciones sobre lo que ya
                       este corriendo (arrancalo antes con -m, o sin opciones en otra terminal).
  -p, -Parar           Para y borra lo que dejo -m (contenedores, red y mocks). No hace pruebas.
  -n, -SinMocks        No arranca ni comprueba los mocks de SOAR y Escaner.
  -h, -Ayuda           Muestra esta ayuda.

Las opciones se escriben por separado (-s -m).

Flujo recomendado para la demo:
  1) Un rato antes, una vez:    probar.ps1            (construye y deja las imagenes guardadas)
  2) En la demo:                probar.ps1 -s         (no reconstruye; arranca, comprueba y espera)
  3) Si lo quieres ya levantado: probar.ps1 -s -m     y luego  probar.ps1 -c   y al final  probar.ps1 -p
'@
}
if ($Ayuda) { Show-Uso; exit 0 }

# 'Continue' a proposito: si una comprobacion falla queremos seguir y ver TODOS los fallos.
$ErrorActionPreference = 'Continue'

# --- Rutas y nombres -----------------------------------------------------------
# $Raiz = raiz del clon, calculada a partir de la ubicacion del script (sirve lance donde se lance).
$Raiz = (Resolve-Path (Join-Path $PSScriptRoot '..\..\..')).Path
$Mod  = Join-Path $Raiz 'modules\07-dashboard'
# Nombre del "proyecto" de compose: aisla esta prueba de cualquier otro docker compose del equipo
# y hace que las imagenes se llamen siempre igual (dashprueba-*), de modo que -s las reutilice.
$Proj = 'dashprueba'
# Copia temporal del .env.example para no tocar el .env real del usuario.
$EnvF = Join-Path ([System.IO.Path]::GetTempPath()) ('probar-dashboard-' + [guid]::NewGuid().ToString('N') + '.env')
# $Fallo pasa a $true si cualquier comprobacion falla; es el codigo de salida final del script.
$script:Fallo = $false
# Arrancado = $true si ESTA ejecucion ha levantado contenedores. Limpiar = $true si hay que pararlos
# al salir. Asi nunca se tira abajo algo que otra ejecucion (por ejemplo con -m) dejo levantado.
$script:Arrancado = $false
$script:Limpiar = -not ($Mantener -or $SoloComprobar)

# --- Funciones de salida con color ------------------------------------------------
function Ok($m)   { Write-Host "  OK    $m" -ForegroundColor Green }
function Bad($m)  { Write-Host "  FALLO $m" -ForegroundColor Red; $script:Fallo = $true }
function Step($m) { Write-Host ''; Write-Host "== $m" -ForegroundColor Cyan }

# --- Utilidades de comprobacion ----------------------------------------------------------
# Get-Text URL -> cuerpo de la respuesta, o cadena vacia si falla la peticion.
function Get-Text($url) {
    try { return (Invoke-WebRequest -UseBasicParsing -Uri $url -TimeoutSec 5).Content } catch { return '' }
}
# Get-ErrorBody URL -> cuerpo de la respuesta AUNQUE sea un error HTTP (404, 500...).
# Get-Text devuelve '' en esos casos porque Invoke-WebRequest lanza una excepcion con cualquier
# codigo de error; esta funcion lee el cuerpo desde la excepcion (PowerShell 5.1 y 7).
function Get-ErrorBody($url) {
    try {
        return (Invoke-WebRequest -UseBasicParsing -Uri $url -TimeoutSec 5).Content
    } catch {
        if ($_.ErrorDetails -and $_.ErrorDetails.Message) { return $_.ErrorDetails.Message }
        if ($_.Exception.Response) {
            try {
                $sr = New-Object System.IO.StreamReader($_.Exception.Response.GetResponseStream())
                return $sr.ReadToEnd()
            } catch { return '' }
        }
        return ''
    }
}
# Test-Url URL -> $true si la URL responde con exito (codigo 2xx).
function Test-Url($url) {
    try { $null = Invoke-WebRequest -UseBasicParsing -Uri $url -TimeoutSec 3; return $true } catch { return $false }
}
# Get-Code URL [METODO] -> codigo HTTP de la respuesta (200, 404...). 0 si no hay conexion.
function Get-Code($url, $metodo = 'Get') {
    try { return [int](Invoke-WebRequest -UseBasicParsing -Uri $url -Method $metodo -TimeoutSec 3).StatusCode }
    catch {
        if ($_.Exception.Response) { return [int]$_.Exception.Response.StatusCode }
        return 0
    }
}
# Peticiones con el token de Identidad (cabecera Authorization: Bearer). $script:Token lo rellena Get-Token.
$script:Token = ''
function Get-CodeAuth($url) {
    try { return [int](Invoke-WebRequest -UseBasicParsing -Uri $url -Headers @{ Authorization = "Bearer $($script:Token)" } -TimeoutSec 5).StatusCode }
    catch {
        if ($_.Exception.Response) { return [int]$_.Exception.Response.StatusCode }
        return 0
    }
}
function Get-TextAuth($url) {
    try { return (Invoke-WebRequest -UseBasicParsing -Uri $url -Headers @{ Authorization = "Bearer $($script:Token)" } -TimeoutSec 5).Content }
    catch {
        if ($_.ErrorDetails -and $_.ErrorDetails.Message) { return $_.ErrorDetails.Message }
        if ($_.Exception.Response) {
            try { return (New-Object System.IO.StreamReader($_.Exception.Response.GetResponseStream())).ReadToEnd() } catch { return '' }
        }
        return ''
    }
}
# Get-Token -> pide un token a Identidad por el proxy del Dashboard con el usuario admin. No imprime nada.
function Get-Token {
    if (-not $script:AdminPass) { return $false }
    try {
        $cuerpo = @{ username = 'admin'; password = $script:AdminPass } | ConvertTo-Json -Compress
        $r = Invoke-RestMethod -Uri 'http://localhost:8007/api/identidad/auth/login' -Method Post -ContentType 'application/json' -Body $cuerpo -TimeoutSec 5
        $script:Token = [string]$r.token
    } catch { $script:Token = '' }
    return [bool]$script:Token
}
function Warn($m) { Write-Host "  AVISO $m" -ForegroundColor Yellow }

# Count-Key URL CLAVE -> cuantas veces aparece "CLAVE": en el JSON de la URL.
# Sirve para contar elementos (p. ej. cuantas alertas hay) sin parsear el JSON.
function Count-Key($url, $key) {
    $t = Get-Text $url
    return ([regex]::Matches($t, '"' + [regex]::Escape($key) + '"\s*:')).Count
}

# --- Utilidades de Docker -----------------------------------------------------------------
# Stop-Prueba -> para y borra los mocks y el proyecto de compose (las imagenes se conservan).
function Stop-Prueba {
    docker rm -f mock-soar mock-scanner *> $null
    Push-Location $Raiz
    docker compose --env-file $EnvF -p $Proj down -v *> $null
    Pop-Location
}
# Start-Mock NOMBRE IMAGEN CARPETA PUERTO -> construye (salvo con -s y si la imagen ya existe) y
# arranca un mock en su puerto. Si ya esta corriendo, lo reutiliza. Devuelve $true si queda en marcha.
function Start-Mock($nombre, $imagen, $dir, $puerto) {
    $corriendo = docker ps --format '{{.Names}}' | Where-Object { $_ -eq $nombre }
    if ($corriendo) { Write-Host "  $nombre ya esta en marcha; se reutiliza"; return $true }
    docker rm -f $nombre *> $null
    $construir = $true
    if ($SinBuild) {
        docker image inspect $imagen *> $null
        if ($LASTEXITCODE -eq 0) { $construir = $false }
    }
    if ($construir) {
        docker build -q -t $imagen $dir | Out-Null
        if ($LASTEXITCODE -ne 0) { return $false }
    }
    docker run -d --rm --name $nombre -p "${puerto}:${puerto}" $imagen | Out-Null
    return ($LASTEXITCODE -eq 0)
}

# try/finally: el bloque finally se ejecuta SIEMPRE al salir (exito, fallo o Ctrl+C) para no
# dejar contenedores ni redes colgando que ocupen los puertos en la siguiente prueba.
try {
    # --- 1. Requisitos ----------------------------------------------------------
    # Con -c no se usa Docker, asi que no se exige. En el resto de modos si.
    Step 'Requisitos'
    if (-not $SoloComprobar) {
        if (-not (Get-Command docker -ErrorAction SilentlyContinue)) {
            Write-Host 'Falta docker (instala Docker Desktop).'; exit 1
        }
        docker compose version *> $null
        if ($LASTEXITCODE -ne 0) { Write-Host "Falta 'docker compose' (v2)."; exit 1 }
        docker info *> $null
        if ($LASTEXITCODE -ne 0) { Write-Host 'Docker no responde (abre Docker Desktop y espera a que arranque).'; exit 1 }
        Ok 'docker y compose disponibles'
    } else {
        Ok 'modo solo-comprobar: no se usa Docker'
    }

    # --- 2. Variables de entorno ------------------------------------------------
    # docker compose lee las URLs de los modulos de un fichero de variables. Partimos de .env.example.
    # El compose exige SIEM_DB_PASSWORD (contrasena de PostgreSQL del SIEM). Se usa la de la terminal si
    # existe y, si no, una de usar y tirar que solo vive en esta copia temporal. Stop-Prueba borra los
    # volumenes de este proyecto, asi que la base de datos no sobrevive con una contrasena ya desconocida.
    $clave = $env:SIEM_DB_PASSWORD
    if (-not $clave) { $clave = [guid]::NewGuid().ToString('N') }
    # SIEM y Escaner exigen token de Identidad en sus GET. Para probar el proxy con token, Identidad necesita
    # la contrasena de "admin": se usa la de la terminal (ADMIN_PASSWORD) si existe y, si no, una de usar y
    # tirar que solo vive en esta copia temporal. Con -c (prueba ya levantada) solo sirve la de la terminal.
    $script:AdminPass = $env:ADMIN_PASSWORD
    if (-not $script:AdminPass) { $script:AdminPass = [guid]::NewGuid().ToString('N') }
    $lineas = (Get-Content (Join-Path $Raiz '.env.example')) | Where-Object { $_ -notmatch '^(SIEM_DB_PASSWORD|ADMIN_PASSWORD)=' }
    $lineas += "SIEM_DB_PASSWORD=$clave"
    $lineas += "ADMIN_PASSWORD=$($script:AdminPass)"
    if ($SoloComprobar) { $script:AdminPass = $env:ADMIN_PASSWORD }
    [System.IO.File]::WriteAllText($EnvF, (($lineas -join "`n") + "`n"), (New-Object System.Text.UTF8Encoding($false)))

    # --- Modo -p: parar lo que dejo -m y salir ----------------------------------
    if ($Parar) {
        Step 'Parando lo que dejo -m'
        Stop-Prueba
        Write-Host '  hecho (contenedores, red y mocks eliminados; las imagenes se conservan)'
        exit 0
    }

    # --- Hay mocks que probar? --------------------------------------------------
    # Los mocks de SOAR y Escaner (servicios Flask con datos fijos) solo se prueban si sus ficheros
    # estan en la rama y no se pidio -n.
    $HayMocks = (-not $SinMocks) -and (Test-Path (Join-Path $Mod 'mocks\mock_SOAR\app.py')) -and (Test-Path (Join-Path $Mod 'mocks\mock_scanner\app.py'))

    if (-not $SoloComprobar) {
        # --- 3. Arranque (se salta con -c) --------------------------------------
        # Proteccion: si ya hay una prueba levantada (por ejemplo con -m), no se arranca otra encima
        # porque los puertos chocarian; se indica que hacer.
        Push-Location $Raiz
        $ya = docker compose --env-file $EnvF -p $Proj ps -q dashboard 2>$null
        Pop-Location
        if ($ya) {
            Write-Host "Ya hay una prueba en marcha (proyecto $Proj)."
            Write-Host 'Usa -c para solo comprobar lo que hay, o -p para pararla antes de volver a arrancar.'
            exit 1
        }

        # "up -d dashboard" arranca el dashboard en segundo plano; por su depends_on arrastra tambien
        # identidad, escaner, siem y soar. Con --build reconstruye las imagenes (usando la cache de
        # Docker); con -s se omite y solo se construyen las que no existan todavia.
        $buildArgs = @()
        if (-not $SinBuild) { $buildArgs = @('--build') }
        if ($SinBuild) { Step 'Arrancando el Dashboard (docker compose, sin reconstruir)' } else { Step 'Arrancando el Dashboard (docker compose)' }
        $script:Arrancado = $true
        Push-Location $Raiz
        docker compose --env-file $EnvF -p $Proj up @buildArgs -d dashboard
        $codigo = $LASTEXITCODE
        Pop-Location
        if ($codigo -ne 0) {
            Write-Host 'docker compose fallo (puertos 8001-8008 ocupados? Si tienes tu entorno levantado, ejecuta antes: docker compose down).'
            $script:Limpiar = $true   # aunque se pidiera -m, si el arranque falla no dejamos restos a medias
            exit 1
        }

        # Mocks: se arrancan aparte, en los puertos 5001 (SOAR) y 5002 (Escaner).
        if ($HayMocks) {
            Step 'Arrancando los mocks de SOAR y Escaner'
            if (-not (Start-Mock 'mock-soar' 'mock-soar' (Join-Path $Mod 'mocks\mock_SOAR') 5001)) { Bad 'el mock SOAR no arranca' }
            if (-not (Start-Mock 'mock-scanner' 'mock-scanner' (Join-Path $Mod 'mocks\mock_scanner') 5002)) { Bad 'el mock Escaner no arranca' }
        }

        # --- 4. Espera activa ---------------------------------------------------
        # Que el contenedor este "arrancado" no significa que ya responda. Se sondea /health cada 2 s
        # hasta 30 veces (60 s maximo) antes de empezar a comprobar.
        Step 'Esperando a que respondan (max. 60 s)'
        $urls = @('http://localhost:8007/health')
        if ($HayMocks) { $urls += @('http://localhost:5001/health', 'http://localhost:5002/health') }
        foreach ($u in $urls) {
            for ($i = 0; $i -lt 30; $i++) {
                if (Test-Url $u) { break }
                Start-Sleep -Seconds 2
            }
        }
    } else {
        # Con -c no se arranca nada: si el Dashboard no responde, se avisa en lugar de dar fallos en cadena.
        if (-not (Test-Url 'http://localhost:8007/health')) {
            Write-Host 'El Dashboard no responde en localhost:8007. Arrancalo antes (sin -c, o con -m) y vuelve a probar.'
            exit 1
        }
    }

    # --- 5. Comprobaciones ------------------------------------------------------
    Step 'Comprobaciones'

    # Dashboard: salud y contenido servido por nginx.
    if ((Get-Text 'http://localhost:8007/health') -match '"ok"') { Ok 'dashboard: /health responde 200 (lo que exige el CI)' } else { Bad 'dashboard: /health' }
    if ((Get-Text 'http://localhost:8007/') -match 'Dashboard Principal') { Ok 'dashboard: la pagina principal se sirve' } else { Bad 'dashboard: pagina principal' }

    # Login: la pagina existe, la principal exige sesion (requireSession) y tiene boton de cierre de sesion,
    # y auth-client.js redirige a login.html. Solo se comprueba que los ficheros estan; el login real
    # contra Identidad se prueba a mano en el navegador.
    if ((Get-Text 'http://localhost:8007/login.html') -match 'Acceso CiberURJC') { Ok 'login: login.html se sirve' } else { Bad 'login: falta login.html' }
    $principal = Get-Text 'http://localhost:8007/'
    $cliente = Get-Text 'http://localhost:8007/auth-client.js'
    if (($principal -match 'requireSession') -and ($principal -match 'logout-btn') -and ($cliente -match 'login\.html')) {
        Ok 'login: la pagina principal redirige al login si no hay sesion y tiene cierre de sesion'
    } else {
        Bad 'login: la pagina principal no tiene la proteccion o el boton de cerrar sesion'
    }

    # Historias DASHG7-22 y DASHG7-25: datos del mock del SIEM y refresco con hora de actualizacion.
    $n = Count-Key 'http://localhost:8007/mocks/siem-alerts.json' 'alert_id'
    if ($n -eq 4) { Ok 'dashboard: el mock del SIEM tiene 4 alertas' } else { Bad "dashboard: el mock del SIEM devuelve $n alertas (esperaba 4)" }
    if ((Get-Text 'http://localhost:8007/SIEM-alert.js') -match 'hora-actualizacion') { Ok 'dashboard: el JS actualiza la hora de ultima actualizacion' } else { Bad 'dashboard: falta la actualizacion de la hora' }

    # Proxy hacia el SIEM real (nginx reenvia /api/siem/ a siem:80 por la red de Docker). Es lo que usa la web
    # (SIEM-client.js), asi que se comprueba que el JS apunta al proxy, que el proxy llega al SIEM y que solo
    # deja pasar GET. No se cuenta el numero de alertas: depende de lo que tenga el SIEM en ese momento.
    if ((Get-Text 'http://localhost:8007/SIEM-client.js') -match '/api/siem/alerts') { Ok 'dashboard: el JS pide las alertas al proxy /api/siem/alerts' } else { Bad 'dashboard: SIEM-client.js no apunta a /api/siem/alerts' }
    # Sin token, el SIEM debe responder 401 (la autenticacion no se puede saltar a traves del proxy).
    if ((Get-Code 'http://localhost:8007/api/siem/alerts') -eq 401) { Ok 'dashboard: /api/siem/alerts sin token responde 401' } else { Bad 'dashboard: /api/siem/alerts sin token no responde 401' }
    if (Get-Token) {
        Ok 'identidad: login de admin a traves del proxy /api/identidad/auth/login'
        if (((Get-CodeAuth 'http://localhost:8007/api/siem/alerts') -eq 200) -and ((Get-TextAuth 'http://localhost:8007/api/siem/alerts') -match '"alerts"')) {
            Ok 'dashboard: el proxy /api/siem/alerts llega al SIEM con token (200 con {"alerts": [...]})'
        } else {
            Bad 'dashboard: /api/siem/alerts con token no responde 200 con alertas (SIEM caido o proxy mal configurado? 502 = SIEM no alcanzable)'
        }
    } elseif ($SoloComprobar -and -not $script:AdminPass) {
        Warn 'sin ADMIN_PASSWORD en la terminal: se omiten las comprobaciones con token ($env:ADMIN_PASSWORD = ... para hacerlas)'
    } else {
        Bad 'identidad: el login de admin por el proxy no devuelve token (Identidad caida o ADMIN_PASSWORD distinta?)'
    }
    if ((Get-Code 'http://localhost:8007/api/siem/alerts' 'Post') -eq 403) {
        Ok 'dashboard: el proxy rechaza metodos distintos de GET (403)'
    } else {
        Bad 'dashboard: el proxy deja pasar metodos distintos de GET (revisar limit_except en default.conf)'
    }

    # Proxy hacia el Escaner real (nginx reenvia /api/escaner/ a escaner:80). Solo GET.
    # El informe de un escaneo inexistente responde 404: se lee el cuerpo con Get-ErrorBody porque
    # Get-Text devuelve cadena vacia ante cualquier codigo de error.
    if ((Get-Text 'http://localhost:8007/ESCANER-client.js') -match '/api/escaner/scans') { Ok 'dashboard: el JS pide los escaneos al proxy /api/escaner/scans' } else { Bad 'dashboard: ESCANER-client.js no apunta a /api/escaner/scans' }
    if ((Get-Code 'http://localhost:8007/api/escaner/scans') -eq 401) { Ok 'dashboard: /api/escaner/scans sin token responde 401' } else { Bad 'dashboard: /api/escaner/scans sin token no responde 401' }
    if ($script:Token) {
        if ((Get-CodeAuth 'http://localhost:8007/api/escaner/scans') -eq 200) { Ok 'dashboard: el proxy llega a GET /scans del Escaner real con token' } else { Bad 'dashboard: /api/escaner/scans con token no responde 200 (502 = Escaner no alcanzable)' }
        $urlNoExiste = 'http://localhost:8007/api/escaner/scans/no-existe/report'
        if (((Get-CodeAuth $urlNoExiste) -eq 404) -and ((Get-TextAuth $urlNoExiste) -match 'SCAN_NOT_FOUND')) {
            Ok 'dashboard: el informe de un escaneo inexistente devuelve 404 con SCAN_NOT_FOUND'
        } else {
            Bad 'dashboard: el informe del Escaner no cumple el contrato (404 con SCAN_NOT_FOUND)'
        }
    }
    if ((Get-Code 'http://localhost:8007/api/escaner/scans' 'Post') -eq 403) { Ok 'dashboard: el proxy del Escaner rechaza metodos distintos de GET (403)' } else { Bad 'dashboard: el proxy del Escaner deja pasar metodos distintos de GET' }

    # Higiene: el Dockerfile solo debe publicar el mock del SIEM, no el codigo de los mocks de Python.
    if ((Get-Code 'http://localhost:8007/mocks/mock_SOAR/app.py') -eq 404) {
        Ok 'dashboard: el codigo de los mocks de Python no se publica en la web'
    } else {
        Bad 'dashboard: /mocks/mock_SOAR/app.py es accesible desde la web (revisar el Dockerfile)'
    }

    # Mocks de SOAR y Escaner (solo si estan en la rama y no se pidio -n): salud y numero de elementos.
    if ($HayMocks) {
        if ((Get-Text 'http://localhost:5001/health') -match '"ok"') { Ok 'mock SOAR: /health responde' } else { Bad 'mock SOAR: /health' }
        $n = Count-Key 'http://localhost:5001/incidents' 'incident_id'
        if ($n -eq 3) { Ok 'mock SOAR: GET /incidents devuelve 3 incidentes' } else { Bad "mock SOAR: /incidents devuelve $n (esperaba 3)" }
        if ((Get-Text 'http://localhost:5002/health') -match '"ok"') { Ok 'mock Escaner: /health responde' } else { Bad 'mock Escaner: /health' }
        $n = Count-Key 'http://localhost:5002/events' 'scan_id'
        if ($n -eq 2) { Ok 'mock Escaner: GET /events devuelve 2 escaneos' } else { Bad "mock Escaner: /events devuelve $n (esperaba 2)" }
        $e = 'http://localhost:5002'
        $idOk = '5b0f1c6e-7a3d-4e21-9c58-0d1f2a3b4c01'
        $idCurso = '5b0f1c6e-7a3d-4e21-9c58-0d1f2a3b4c02'
        if ((Get-Code "$e/scans") -eq 200) { Ok 'mock Escaner: GET /scans responde 200' } else { Bad 'mock Escaner: GET /scans' }
        $n = Count-Key "$e/scans/$idOk/report" 'event_id'
        if ($n -eq 3) { Ok 'mock Escaner: el informe del escaneo terminado trae 3 hallazgos' } else { Bad "mock Escaner: el informe trae $n hallazgos (esperaba 3)" }
        if ((Get-Text "$e/scans/$idOk/report") -match '"source":\s*"scanner"') { Ok 'mock Escaner: los hallazgos usan source "scanner"' } else { Bad 'mock Escaner: source distinto de "scanner"' }
        if ((Get-Code "$e/scans/$idCurso/report") -eq 202) { Ok 'mock Escaner: escaneo en curso devuelve 202' } else { Bad 'mock Escaner: el escaneo en curso no devuelve 202' }
        if ((Get-Code "$e/scans/no-existe/report") -eq 404) { Ok 'mock Escaner: escaneo inexistente devuelve 404' } else { Bad 'mock Escaner: el inexistente no devuelve 404' }
        if ((Get-Code "$e/scans/scan-fallo/report") -eq 500) { Ok 'mock Escaner: el fallo devuelve 500' } else { Bad 'mock Escaner: el fallo no devuelve 500' }
    } elseif ($SinMocks) {
        Write-Host '  (mocks de SOAR y Escaner: omitidos por -n)'
    } else {
        Write-Host '  (mocks de SOAR y Escaner: no estan en esta rama; se omiten)'
    }

    # Salud de los modulos (proxy /api/salud/)
    if ((Get-Text 'http://localhost:8007/SALUD-client.js') -match '/api/salud/') { Ok 'salud: el JS consulta el proxy /api/salud/' } else { Bad 'salud: SALUD-client.js no apunta a /api/salud/' }
    if ((Get-Code 'http://localhost:8007/api/salud/identidad') -eq 200) { Ok 'salud: modulo disponible (identidad) responde 200' } else { Bad 'salud: /api/salud/identidad no responde 200' }
    $h = Get-Code 'http://localhost:8007/api/salud/honeypot'
    if ($h -eq 200) { Ok 'salud: modulo disponible (honeypot) responde 200' } else { Write-Host "  AVISO salud: /api/salud/honeypot da $h (esperaba 200; el Dashboard no alcanza al Honeypot, pendiente de tarjeta)" -ForegroundColor Yellow }
    if ((Get-Code 'http://localhost:8007/api/salud/identidad' 'Post') -eq 403) { Ok 'salud: el proxy rechaza metodos distintos de GET (403)' } else { Bad 'salud: el proxy de salud deja pasar metodos distintos de GET' }
        # Modulo no disponible: solo si esta ejecucion arranco los contenedores
    if ($script:Arrancado) {
        Push-Location $Raiz
        docker compose --env-file $EnvF -p $Proj stop identidad *> $null
        Pop-Location
        $c = Get-Code 'http://localhost:8007/api/salud/identidad'
        if (($c -eq 502) -or ($c -eq 504)) { Ok "salud: modulo no disponible (identidad parada) da $c" } else { Bad "salud: con identidad parada el proxy da $c (esperaba 502 o 504)" }
        # Se vuelve a levantar para que la prueba visual y el login funcionen
        Push-Location $Raiz
        docker compose --env-file $EnvF -p $Proj start identidad *> $null
        Pop-Location
        for ($i = 0; $i -lt 15; $i++) { if (Test-Url 'http://localhost:8001/health') { break }; Start-Sleep -Seconds 2 }
    }
    # --- 6. Resultado y prueba visual -------------------------------------------
    Write-Host ''
    if (-not $script:Fallo) { Write-Host 'TODO CORRECTO' -ForegroundColor Green } else { Write-Host 'HAY FALLOS (arriba)' -ForegroundColor Red }
    Write-Host ''
    Write-Host 'Prueba visual: abre http://localhost:8007. Te lleva al login: inicia sesion con una cuenta valida del servicio Identidad.'
    Write-Host 'Despues deberias ver las alertas reales del SIEM ordenadas por severidad (si el SIEM no tiene ninguna,'
    Write-Host "la lista sale vacia), la hora real en 'Ultima actualizacion' (cambia sola cada 30 s) y el boton"
    Write-Host "'Cerrar Sesion', que te devuelve al login."
    # Solo se pausa si el script arranco el mismo los contenedores y los va a limpiar: asi puedes mirar
    # el navegador antes de que se paren. Con -m o -c no hay nada que limpiar, asi que no se espera.
    # Si no hay terminal interactiva (CI, redirecciones) tampoco se espera.
    if ($script:Limpiar -and $script:Arrancado -and -not [Console]::IsInputRedirected) { Read-Host 'Pulsa Enter para parar todo y limpiar' | Out-Null }
    exit ([int]$script:Fallo)
}
finally {
    # --- Limpieza (solo de lo que arranco esta ejecucion y solo si no se pidio -m) -------------
    if ($script:Arrancado -and $script:Limpiar) {
        Step 'Limpiando'
        Stop-Prueba
        Write-Host '  hecho'
    } elseif ($script:Arrancado) {
        Write-Host ''
        Write-Host 'Todo sigue levantado (-m). Para pararlo:  powershell -ExecutionPolicy Bypass -File modules\07-dashboard\scripts\probar.ps1 -p'
    }
    Remove-Item $EnvF -ErrorAction SilentlyContinue
}