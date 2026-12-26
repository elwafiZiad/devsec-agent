// Follow-up of one incident: human decision, temporary block, history. Loaded before dashboard.js, whose helpers it uses.
const STATES = {new: 'Nouveau', to_review: 'À examiner', confirmed: 'Confirmé', in_progress: 'Action en cours',
                false_positive: 'Faux positif', resolved: 'Résolu', unresolved: 'Non résolu'};
const CHOICES = {to_review: 'Demander un examen', confirmed: 'Confirmer', false_positive: 'Faux positif',
                 resolved: 'Marquer résolu', unresolved: 'Marquer non résolu'};
const AUDIT = {decision: 'Décision', 'block.proposed': 'Blocage proposé', 'block.approved': 'Blocage approuvé', 'block.refused': 'Blocage refusé',
               'block.sent': 'Blocage envoyé', 'block.active': 'Blocage appliqué', 'block.uncertain': 'Résultat inconnu',
               'block.revoked': 'Levée demandée', 'block.lifted': 'Blocage levé', 'block.ended': 'Blocage terminé',
               'block.failed': 'Blocage en échec', 'block.expired': 'Accord expiré', 'block.cancelled': 'Blocage annulé'};
const LOAD_ERROR = 'Impossible de charger le dossier. Nouvel essai automatique.';
let treated = null, treatmentRequest = 0;

function stateBadge(state) {
 const badge = document.createElement('span');
 badge.className = 'badge state-' + state;
 badge.textContent = STATES[state] || state;
 return badge;
}
function followNote(incident) {
 const added = incident.new_evidence;
 return [added && added + (added === 1 ? ' nouvelle preuve' : ' nouvelles preuves') + ' depuis la décision',
         incident.action_state === 'proposed' && 'Blocage à approuver'].filter(Boolean).join(' · ');
}
function treatButton(incident) {
 return actionButton('Traiter', () => {
   treated = incident.id;
   snapshots.delete('treatment');
   $('treatment-note').value = '';
   treatmentError('');
   inspectSection('treatment', 'Traitement · ' + incident.rule + ' #' + incident.id);
   refreshTreatment();
 });
}
function actionButton(label, run) {
 const button = document.createElement('button');
 button.className = 'subtle';
 button.textContent = label;
 button.onclick = run;
 return button;
}
function treatmentError(message) {
 $('treatment-error').textContent = message;
 $('treatment-error').hidden = !message;
}
const treating = () => $('inspector').open && !$('treatment').hidden;

async function refreshTreatment() {
 const request = ++treatmentRequest;
 try {
   const data = await get('/incidents/' + treated + '/decisions');
   if (request !== treatmentRequest) return;
   if ($('treatment-error').textContent === LOAD_ERROR) treatmentError('');
   if (changed('treatment', data)) renderTreatment(data);
 } catch { if (request === treatmentRequest) treatmentError(LOAD_ERROR); }
}
async function send(path, body) {
 for (const button of $('treatment').querySelectorAll('button')) button.disabled = true;
 try {
   const response = await fetch(path, {method: 'POST', headers: {'Content-Type': 'application/json'}, body: JSON.stringify(body || {})});
   if (response.status === 401) { location.href = '/login'; return; }
   const result = await response.json();
   if (!response.ok) throw Error(typeof result.detail === 'string' ? result.detail : 'Demande refusée.');
   treatmentError('');
   if (path.endsWith('/decisions')) $('treatment-note').value = '';
 } catch (error) { treatmentError(error.message); }
 snapshots.delete('treatment');
 await refreshTreatment();
 refresh();
}

function renderTreatment(data) {
 $('treatment-state').replaceWith(Object.assign(stateBadge(data.state), {id: 'treatment-state'}));
 $('treatment-facts').textContent = ['Gravité ' + ({low: 'faible', medium: 'moyenne', high: 'haute'}[data.severity] || data.severity),
   data.source_ip, data.service, 'du ' + fmt(data.started_at) + ' au ' + fmt(data.last_event_at)].join(' · ');
 $('treatment-new').textContent = followNote({new_evidence: data.new_evidence});
 $('treatment-new').hidden = !data.new_evidence;
 const required = data.choices.filter(choice => choice.note_required).length;
 $('treatment-required').textContent = !data.choices.length ? '' : !required ? '(facultative)' : required === data.choices.length ? '(obligatoire)'
   : '(obligatoire pour ' + data.choices.filter(choice => choice.note_required).map(choice => '« ' + label(choice, data) + ' »').join(', ') + ')';
 $('treatment-note').disabled = !data.choices.length;
 $('treatment-choices').replaceChildren(...data.choices.map(choice => actionButton(label(choice, data), () => {
   const note = $('treatment-note').value.trim();
   if (choice.note_required && !note) { treatmentError('Écris d’abord une justification.'); $('treatment-note').focus(); return; }
   send('/incidents/' + data.id + '/decisions', {state: choice.state, note, revision: data.revision});
 })));
 if (!data.choices.length) $('treatment-choices').textContent = 'Décision possible à la fin de l’action en cours.';
 renderBlock(data);
 $('treatment-history').replaceChildren(...data.history.map(entry => {
   const line = document.createElement('li'), change = document.createElement('strong');
   change.textContent = AUDIT[entry.kind] || entry.kind;
   if (entry.before !== entry.after) change.textContent += ' · ' + STATES[entry.before] + ' → ' + STATES[entry.after];
   const who = document.createElement('span');
   who.className = 'muted';
   who.textContent = fmt(entry.at) + ' · ' + entry.actor;
   who.title = entry.evidence_count + ' preuves · ' + entry.rules_version + ' · ' + entry.model_version;
   line.append(change, document.createElement('br'), who);
   if (entry.note) line.append(document.createElement('br'), entry.note);
   return line;
 }));
 if (!data.history.length) $('treatment-history').textContent = 'Aucune décision enregistrée.';
}
const label = (choice, data) => choice.state === 'to_review' && data.state !== 'new' ? 'Rouvrir' : CHOICES[choice.state];

function renderBlock(data) {
 const {action, obstacle, seconds} = data.block, box = $('treatment-block');
 const maintainer = document.body.dataset.role === 'mainteneur';
 const line = text => { const p = document.createElement('p'); p.textContent = text; box.appendChild(p); return p; };
 const span = value => value % 60 ? value + ' s' : value / 60 + ' min';
 box.replaceChildren();
 const open = action && ['proposed', 'approved', 'running', 'uncertain', 'active', 'lifting'].includes(action.state);
 if (action) line(action.message);
 if (action && open) {
   line(['Cible : ' + action.target, 'Durée : ' + span(action.seconds), 'Proposé par ' + action.proposed_by,
         action.decided_by && 'Approuvé par ' + action.decided_by].filter(Boolean).join(' · '));
   if (action.state === 'proposed') {
     line('Effet : l’application de test refuse toutes les requêtes de cette adresse, puis les accepte de nouveau. Proposition valable jusqu’à ' + clock(action.expires_at) + '.');
     if (maintainer) {
       box.append(actionButton('Approuver ce blocage', () => send('/actions/' + action.id + '/approve', {context: action.context})), ' ',
                  actionButton('Refuser', () => send('/actions/' + action.id + '/reject')));
     } else line('Accord réservé au mainteneur.');
   } else if (action.ends_at) {
     line('').dataset.end = action.ends_at;
     countdown();
     if (action.state === 'active' || action.state === 'uncertain') {
       if (maintainer) box.append(actionButton('Lever maintenant', () => send('/actions/' + action.id + '/revoke')));
       else line('Levée anticipée réservée au mainteneur.');
     }
   }
   return;
 }
 if (obstacle) { line(obstacle); return; }
 line('Adresse : ' + data.source_ip + ' · ' + span(seconds) + ', avec levée automatique. Le mainteneur doit donner son accord.');
 box.append(actionButton('Proposer le blocage', () => send('/incidents/' + data.id + '/block', {revision: data.revision})));
}
const clock = text => new Date(text).toLocaleTimeString('fr-FR');
function countdown() {
 const line = $('treatment-block').querySelector('[data-end]');
 if (!line) return;
 const left = Math.max(0, Math.ceil((Date.parse(line.dataset.end) - Date.now()) / 1000));
 line.textContent = 'Fin prévue à ' + clock(line.dataset.end) + (left ? ' · encore ' + Math.floor(left / 60) + ' min ' + String(left % 60).padStart(2, '0') + ' s' : '');
}
setInterval(() => { if (treating()) countdown(); }, 1000);
setInterval(() => { if (treating()) refreshTreatment(); }, 2000);
