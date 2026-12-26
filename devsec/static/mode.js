// Change of mode asked by the maintainer. The services restart on the other database, then the page reloads by itself.
const switching = $('switching');
if (switching) {
 const status = $('switching-status'), close = $('switching-close');
 const say = (text, over) => { status.textContent = text; close.hidden = !over; };
 switching.oncancel = event => { if (close.hidden) event.preventDefault(); };
 close.onclick = () => switching.close();
 for (const button of document.querySelectorAll('.mode button')) {
   button.onclick = async () => {
     if (button.getAttribute('aria-pressed') === 'true') return;
     $('switching-title').textContent = 'Passage au mode « ' + button.textContent + ' »';
     say('DevSec redémarre ses services sur l’autre base de données. Rien n’est effacé. La page se rechargera toute seule, en général en moins de 30 secondes.');
     switching.showModal();
     let response = null;
     try {
       response = await fetch('/mode', {method: 'POST', headers: {'Content-Type': 'application/json'}, body: JSON.stringify({mode: button.dataset.mode})});
     } catch { /* The API may stop before its answer arrives: wait for the next one all the same. */ }
     if (response && response.status === 401) { location.href = '/login'; return; }
     if (response && !response.ok) {
       const detail = (await response.json().catch(() => ({}))).detail;
       say(typeof detail === 'string' ? detail : 'Changement de mode refusé.', true);
       return;
     }
     awaitRestart(Date.now(), say);
   };
 }
}
async function awaitRestart(since, say) {
 try {
   const response = await fetch('/stats');
   if (response.status === 401) { location.href = '/login'; return; }
   if (response.ok && (await response.json()).start_id !== document.body.dataset.start) { location.reload(); return; }
 } catch { /* Expected while the services restart. */ }
 if (Date.now() - since > 90000) say('Le changement prend plus de temps que prévu. Regarde la fenêtre PowerShell où DevSec tourne : elle indique ce qui se passe.', true);
 setTimeout(() => awaitRestart(since, say), 1000);
}
