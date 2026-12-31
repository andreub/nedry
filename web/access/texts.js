import { spanish } from '../src/texts.js';

const en = {
  nothing: 'Nothing to do here', nothingHow: 'This page opens from a request of Nedry, or from the code that a host shows in its terminal.',
  framed: 'This page does not work inside of another one.',
  addTitle: 'Give access to repositories from', addWhat: 'With a passkey of this page you can give the agents of that host access to repositories at GitHub. It is another one than the passkey of your hub, so not even the hub can use it.',
  addOnlyIf: 'Go on only if you have just run "nedry approver access" on that host and this comes from its terminal.', hub: 'Its hub is',
  create: 'Create the passkey', check: 'Check and use', use: 'Use my passkey', oneMore: 'Created. One more touch to check it.', changed: 'This host had another key before. That is normal only if it was installed again.', changedSure: 'Yes, it was installed again',
  appTitle: 'Your GitHub App', appWhat: 'Nedry needs an App of yours to give access. GitHub asks you to confirm it, and you do not have to copy anything.', appKey: 'Its key stays encrypted: only your passkey opens it.', appGo: 'Create it at GitHub',
  saveTitle: 'Save the App', saveWhat: 'GitHub has created it. With your passkey its key is encrypted.', save: 'Save', otherVisit: 'This does not come from the App that you started here. Start again from your hub.',
  giveTitle: 'Request', give: 'Access to a repository', giveNew: 'New repository', repo: 'Repository', newPrivate: 'It does not exist yet. It is created private.',
  will: 'If you approve', reads: 'It always reads, without asking.', writes: 'It can ask to push to', writesNote: 'You approve each push. Never to the main branch.', none: 'It cannot ask to push.', also: 'Others of that host keep theirs:',
  sets: 'One workflow is added to the main branch. It checks your signature in each push.', setsAll: 'The other workflows can only read, unless they say something else.',
  approve: 'Approve', deny: 'Deny', noReason: 'It gave no reason.', odd: 'There are invisible or unusual characters. They are marked.', retry: 'Try again', sure: 'Give it all the same', unsigned: 'This is what the hub says until you approve. Then your passkey checks that the host signed it.',
  steps: { repository: 'Looking at the repository…', gate: 'Preparing the repository…', key: 'Giving access…' }, signing: 'Waiting for the passkey…',
  noPrf: 'This password manager cannot do the second signature. Use the one of the phone or of the browser.', cancelled: 'The passkey was not used. Nothing changed.', failed: 'Something failed. Nothing was approved.', wrongKey: 'That passkey does not open what this page keeps.',
  noVault: 'This page does not know that host yet', noVaultHow: 'Run this in its terminal and scan the code:',
  stops: {
    offline: () => 'GitHub does not answer. Try again.', github: (d) => `GitHub said no: ${d}`, install: () => 'The App does not have that repository. Give it at GitHub and try again here.', exists: () => 'There is already a repository with that name.',
    archived: () => 'That repository is archived: nobody can change it.', othergate: () => 'That repository has a workflow nedry.yml of another hub, or that Nedry did not write. Nothing changed.', protected: () => 'The rules of that repository do not let the App change its main branch. Add the App to those that may skip them.',
    key: () => 'That key is already at GitHub and can write. Nothing was given.', writers: (d) => `These workflows can write in the repository: ${d.join(', ')}. If one of them runs code of a branch, an agent could change the main branch with it.`,
    stranger: () => 'This page does not know that host. Run on it: sudo nedry approver access', forged: () => 'The host did not sign this request. Somebody changed it on the way. Nothing was approved.', rules: () => 'The branches or the passkeys of this request are not right. Nothing was approved.', stays: (d) => `This request ended and no access was given, but its read key may still be at GitHub. Try again to remove it, or delete it there, in the deploy keys of the repository: ${d}`, lost: () => 'GitHub did not say whether it created the repository. Try again to find out.', maybe: () => 'There is a repository with that name now. It is probably the one of a moment ago. Look at it at GitHub: go on only if it is new.', full: () => 'That repository has 50 permissions already. Remove one of its workflow nedry.yml first. Nothing changed.', late: () => 'This request ended while it was open. No access was given: it has to be asked for again. What is ready at GitHub is used then; if the repository is already created, ask without --new.', noapp: () => 'First you need your GitHub App.',
  },
  atGithub: 'Open GitHub', makeApp: 'Create the App',
};
const es = {
  nothing: 'Aquí no hay nada que hacer', nothingHow: 'Esta página se abre desde una petición de Nedry, o desde el código que un servidor muestra en su terminal.',
  framed: 'Esta página no funciona dentro de otra.',
  addTitle: 'Dar acceso a repositorios desde', addWhat: 'Con una passkey de esta página podrás dar a los agentes de ese servidor acceso a repositorios de GitHub. No es la misma que la de tu hub, así que ni el hub puede usarla.',
  addOnlyIf: 'Sigue solo si acabas de ejecutar "nedry approver access" en ese servidor y esto sale de su terminal.', hub: 'Su hub es',
  create: 'Crear la passkey', check: 'Comprobar y usar', use: 'Usar mi passkey', oneMore: 'Creada. Falta usarla una vez para comprobarla.', changed: 'Este servidor tenía antes otra clave. Solo es normal si se ha reinstalado.', changedSure: 'Sí, se ha reinstalado',
  appTitle: 'Tu GitHub App', appWhat: 'Nedry necesita una App tuya para dar acceso. GitHub te pide que la confirmes, y no tienes que copiar nada.', appKey: 'Su clave se guarda cifrada: solo la abre tu passkey.', appGo: 'Crearla en GitHub',
  saveTitle: 'Guardar la App', saveWhat: 'GitHub ya la ha creado. Con tu passkey se cifra su clave.', save: 'Guardar', otherVisit: 'Esto no viene de la App que empezaste aquí. Empieza otra vez desde tu hub.',
  giveTitle: 'Petición', give: 'Acceso a un repositorio', giveNew: 'Repositorio nuevo', repo: 'Repositorio', newPrivate: 'Todavía no existe. Se crea privado.',
  will: 'Si lo apruebas', reads: 'Lee siempre, sin preguntar.', writes: 'Puede pedir subir a', writesNote: 'Tú apruebas cada subida. Nunca a la rama principal.', none: 'No puede pedir subir nada.', also: 'Otros de ese servidor conservan las suyas:',
  sets: 'Se añade un workflow a la rama principal. Comprueba tu firma en cada subida.', setsAll: 'Los demás workflows solo pueden leer, salvo que digan otra cosa.',
  approve: 'Aprobar', deny: 'Rechazar', noReason: 'No ha dado ningún motivo.', odd: 'Hay caracteres invisibles o poco comunes. Están marcados.', retry: 'Volver a intentarlo', sure: 'Darlo igualmente', unsigned: 'Hasta que apruebes, esto es lo que dice el hub. Después tu passkey comprueba que lo ha firmado el servidor.',
  steps: { repository: 'Mirando el repositorio…', gate: 'Preparando el repositorio…', key: 'Dando acceso…' }, signing: 'Esperando a la passkey…',
  noPrf: 'Este gestor de contraseñas no puede hacer la segunda firma. Usa el del móvil o el del navegador.', cancelled: 'No se ha usado la passkey. No ha cambiado nada.', failed: 'Algo ha fallado. No se ha aprobado nada.', wrongKey: 'Esa passkey no abre lo que guarda esta página.',
  noVault: 'Esta página todavía no conoce ese servidor', noVaultHow: 'Ejecuta esto en su terminal y escanea el código:',
  stops: {
    offline: () => 'GitHub no contesta. Vuelve a intentarlo.', github: (d) => `GitHub ha dicho que no: ${d}`, install: () => 'La App no tiene ese repositorio. Dáselo en GitHub y vuelve a intentarlo aquí.', exists: () => 'Ya hay un repositorio con ese nombre.',
    archived: () => 'Ese repositorio está archivado: nadie puede cambiarlo.', othergate: () => 'Ese repositorio tiene un workflow nedry.yml de otro hub, o que no ha escrito Nedry. No ha cambiado nada.', protected: () => 'Las reglas de ese repositorio no dejan que la App cambie su rama principal. Añade la App a quienes pueden saltárselas.',
    key: () => 'Esa clave ya está en GitHub y puede escribir. No se ha dado nada.', writers: (d) => `Estos workflows pueden escribir en el repositorio: ${d.join(', ')}. Si alguno ejecuta código de una rama, un agente podría cambiar con él la rama principal.`,
    stranger: () => 'Esta página no conoce ese servidor. Ejecuta en él: sudo nedry approver access', forged: () => 'El servidor no ha firmado esta petición. Alguien la ha cambiado por el camino. No se ha aprobado nada.', rules: () => 'Las ramas o las passkeys de esta petición no son correctas. No se ha aprobado nada.', stays: (d) => `Esta petición ha caducado y no se ha dado acceso, pero su clave de lectura puede seguir en GitHub. Vuelve a intentarlo para quitarla, o bórrala allí, en las deploy keys del repositorio: ${d}`, lost: () => 'GitHub no ha dicho si ha creado el repositorio. Vuelve a intentarlo para saberlo.', maybe: () => 'Ahora hay un repositorio con ese nombre. Seguramente es el de hace un momento. Míralo en GitHub: sigue solo si es nuevo.', full: () => 'Ese repositorio ya tiene 50 permisos. Quita antes alguno de su workflow nedry.yml. No ha cambiado nada.', late: () => 'Esta petición ha caducado mientras estaba abierta. No se ha dado acceso: hay que volver a pedirlo. Lo que ya esté listo en GitHub se aprovechará; si el repositorio ya está creado, hay que pedirlo sin --new.', noapp: () => 'Primero necesitas tu GitHub App.',
  },
  atGithub: 'Abrir GitHub', makeApp: 'Crear la App',
};
export const A = spanish ? es : en;
