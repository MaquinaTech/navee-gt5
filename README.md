# Navee GT5 Max — companion

App de bolsillo para controlar **tu propio** patinete Navee GT5 Max por Bluetooth,
sin depender de la app oficial. Pensada para no quedarte tirado cuando esa app falla.

- **Bloquear / desbloquear** el patín.
- **Estado**: batería, velocidad, kilómetros, firmware y número de serie.
- Se **reconecta sola** si el Bluetooth se cae.
- Se **instala en la pantalla de inicio** (PWA) y abre a pantalla completa.
- Todo ocurre en el navegador. **Nada sale a ningún servidor.** Sin seguimiento.

> No sube la velocidad por encima del límite de fábrica ni toca el firmware:
> solo usa las órdenes de diario que el patín ya obedece.

## Cómo funciona

Es una página Web Bluetooth. No hay nada que compilar ni instalar desde una tienda.

- **Android (tu Honor):** ábrela en **Chrome** y, en el menú ⋮, *Añadir a pantalla de inicio*.
- **iPhone:** Safari no tiene Web Bluetooth; usa el navegador **Bluefy**.

Web Bluetooth exige una página servida por **HTTPS** (o `localhost`). Opciones para tenerla en el móvil:

### Opción A — GitHub Pages (la más cómoda)
Sube este repo a GitHub y activa Pages. Quedará en
`https://<usuario>.github.io/navee-gt5/`. Ábrela en Chrome en el móvil.

### Opción B — Probar en el ordenador
```
cd navee-gt5
python3 -m http.server 8777
```
Abre `http://localhost:8777` en Chrome de escritorio (con un adaptador BLE).

## Uso

1. Enciende el patín y tenlo cerca.
2. Pulsa **Conectar** y elige tu patín (aparece como `NAVEE…`).
3. Usa **Bloquear / Desbloquear**. El estado se actualiza solo.

### Si el patín rechaza las órdenes (vinculado a una cuenta)
La mayoría de patines obedecen las órdenes de diario sin identificación. Si el tuyo
las rechaza, abre **Avanzado** y escribe el **id numérico de tu cuenta Navee**.

## Protocolo

BLE de la línea de patinetes Navee, documentado por la comunidad y reescrito aquí
desde cero. Servicio GATT `0000d0ff-…`, tramas `55 AA … FE FD`, orden de bloqueo
`0x51`, lectura de estado `0x70`. Detalle en la cabecera de `app.js`.

## Aviso

Para tu propio vehículo. Úsalo bajo tu responsabilidad.
