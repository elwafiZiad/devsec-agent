const $ = id => document.getElementById(id);
let selectedIp = "";
let before = null, nextCursor = null, busy = false;
let incidentBefore=null, incidentNext=null;
const fmt = text => new Date(text).toLocaleString('fr-FR', {hour12:false});
function selectView() {
 const links = Array.from(document.querySelectorAll('.rail nav a'));
 const current = links.find(link => link.hash === location.hash) || links[0];
 for (const link of links) {
   if (link === current) link.setAttribute('aria-current','page');
   else link.removeAttribute('aria-current');
 }
 for (const section of document.querySelectorAll('[data-view]')) {
   section.hidden = '#' + section.dataset.view !== current.hash;
 }
 $('view-title').textContent = current.textContent;
 document.title = [current.textContent, document.body.dataset.modeName, 'DevSec'].join(' · ');
 window.scrollTo(0,0);
}
window.addEventListener('hashchange', selectView);
selectView();

let proofRequest = 0;
function inspectSection(id, title) {
 for (const section of $('inspector').querySelectorAll('section')) section.hidden = section.id !== id;
 $('inspector-title').textContent = title;
 if (!$('inspector').open) $('inspector').showModal();
}
async function get(url){const r=await fetch(url);if(r.status===401){location.href='/login';throw Error('Connexion expirée');}if(r.status===422)throw Error('Adresse IP invalide');if(!r.ok)throw Error('API indisponible');return r.json();}
const snapshots = new Map();
function changed(id, data) {
 const next = JSON.stringify(data);
 if (snapshots.get(id) === next) return false;
 snapshots.set(id,next);
 return true;
}
// Fixed wording for every event type: replayed logs and the test application share the same views.
function eventLabel(event) {
 switch (event.event_type) {
   case 'http.access': return 'HTTP ' + event.status_code;
   case 'auth.failure': return 'Refusée';
   case 'auth.success': return event.schedule && event.environment !== 'replay' ? 'Acceptée · ' + event.schedule.status : 'Acceptée';
   case 'audit.task_granted': return 'Autorisation · ' + event.operation;
   case 'audit.task_action': return (event.result === 'executed' ? 'Exécutée · ' : 'Refusée · ') + event.operation;
   case 'audit.role_change': return event.old_role + ' → ' + event.new_role;
   case 'audit.rights_change': return 'Droits · ' + event.operation;
   case 'audit.privileged_operation': return 'Opération · ' + event.operation;
   case 'session.command': return 'Commande exécutée';
   case 'api.call': return {allowed: 'Autorisé', denied: 'Refusé', error: 'Erreur'}[event.result] + (event.sensitive ? ' · sensible' : '');
   default: return event.operation || event.event_type;
 }
}
const eventTarget = event => event.path ? event.method + ' ' + event.path : event.api || '—';
function cell(row,text){const c=document.createElement('td');c.textContent=text;row.appendChild(c);return c;}
async function refresh(){if(busy)return;busy=true;try{
 const params=new URLSearchParams();if($('filter').value)params.set('event_type',$('filter').value);if(selectedIp)params.set('source_ip',selectedIp);if(before)params.set('before',before);
 const [data,s,inc,ci,deployments]=await Promise.all([get('/events?'+params),get('/stats'),get('/incidents?'+incidentQuery()),get('/ci/incidents'),get('/deployments')]);
 if (s.start_id !== document.body.dataset.start) { location.reload(); return; }
 if (changed('deployments',deployments)) renderDeployments(deployments); if (changed('ci-source',ci.source)) renderSource(ci.source); if (changed('ci',ci.items)) renderCI(ci.items); if (changed('incidents',[inc,s.incidents,incidentBefore,$('incident-state').value])) renderIncidents(inc,s.incidents);
 $('total').textContent=s.total;$('failures').textContent=s.failures;$('successes').textContent=s.successes;$('storage').textContent=s.storage==='postgresql'?'PostgreSQL':'SQLite · local';
 const c=s.collector, active=c&&(Date.now()-Date.parse(c.last_seen_at))<15000;
 $('connection').textContent=active?'● Collecteur actif':'○ Collecteur en attente';
 $('collector-status').textContent=c?`Collecteur du laboratoire · dernier contact ${fmt(c.last_seen_at)} · ${c.pending} en attente · ${c.quarantined} en quarantaine`:'Aucun contact reçu du collecteur.';
 const body=$('events');if (changed('events',data.items)) { body.replaceChildren();
 for(const item of data.items){const row=document.createElement('tr');cell(row,fmt(item.event_time));const badge=document.createElement('span');badge.className='badge '+(item.outcome || (item.result==='denied' ? 'failure' : ''));badge.textContent=eventLabel(item);cell(row,'').appendChild(badge);cell(row,item.source_ip || '—');cell(row,eventTarget(item));cell(row,item.user_id || '—');const b=document.createElement('button');b.className='subtle';b.textContent='Voir le log';b.onclick=()=>{++proofRequest;$('payload').textContent=JSON.stringify(item,null,2);inspectSection('detail', 'Événement #'+item.id);};cell(row,'').appendChild(b);body.appendChild(row);}
 }
 $('empty').hidden=data.items.length>0;nextCursor=data.next_cursor;$('older').hidden=!nextCursor;$('latest').hidden=!before;$('updated').textContent='Actualisé à '+new Date().toLocaleTimeString('fr-FR')+' · heures locales';
 }catch(e){if(e.message==='Adresse IP invalide'){snapshots.delete('events');$('ip-error').textContent=e.message;$('events').replaceChildren();$('older').hidden=true;return;}$('connection').textContent='○ Connexion interrompue';$('collector-status').textContent='Impossible de récupérer les données. Nouvelle tentative automatique dans 3 secondes.';}finally{busy=false;}}
$('ip-form').onsubmit=e=>{e.preventDefault();selectedIp=$('ip').value.trim();$('ip-error').textContent='';before=null;refresh();};
$('filter').onchange=()=>{before=null;refresh();};$('older').onclick=()=>{before=nextCursor;refresh();};$('latest').onclick=()=>{before=null;refresh();};refresh();setInterval(refresh,3000);


function renderIncidents(data,total){
 $('incident-count').textContent=total;
 const list=$('incident-list');list.replaceChildren();
 if(!data.items.length){const p=document.createElement('p');p.className='source-status';p.textContent=$('incident-state').value?'Aucun incident dans cet état.':'Aucun incident détecté.';list.appendChild(p);}
 const labels = {R1:'Échecs de connexion répétés', R2:'Scan HTTP possible', R3:'Privilèges à examiner',
                 R4:'Connexion hors planning', C1:'Accès sensible après des échecs de connexion',
                 C2:'Accès sensible après une exploration', C3:'Privilèges suspects après une connexion atypique'};
 for (const incident of data.items) {
   const item = document.createElement('article'), summary = document.createElement('div');
   item.className = 'incident-row';
   const title = document.createElement('strong'), rule = document.createElement('span');
   rule.className = 'rule-tag';
   rule.textContent = incident.rule;
   const cloud = incident.service === 'compte-aws';
   title.append(rule, cloud && incident.rule === 'R2' ? 'Exploration d’API possible' : labels[incident.rule] || incident.rule, ' ', stateBadge(incident.state));
   const meta = document.createElement('p');
   const context = {R1:incident.peak_count+' échecs / 5 min', R2:incident.peak_count+(cloud ? ' appels distincts / 60 s' : ' routes / 60 s'),
                    R4:'Gravité faible', C1:incident.peak_count+(incident.peak_count === 1 ? ' accès lié' : ' accès liés'),
                    C2:incident.peak_count+(incident.peak_count === 1 ? ' accès sensible' : ' accès sensibles'),
                    C3:incident.peak_count+(incident.peak_count === 1 ? ' opération privilégiée' : ' opérations privilégiées')};
   meta.textContent = ['#'+incident.id, incident.source_ip, incident.user_id, context[incident.rule],
                       incident.service, fmt(incident.last_event_at), followNote(incident)].filter(Boolean).join(' · ');
   summary.append(title, meta);
   const button = document.createElement('button');
   button.className = 'subtle';
   button.textContent = 'Voir les preuves';
   button.onclick = async () => {
     const marker = ++proofRequest;
     inspectSection('detail', 'Preuves · '+incident.rule+' #'+incident.id);
     $('payload').textContent = 'Chargement…';
     try {
       const detail = await get('/incidents/'+incident.id);
       if (marker === proofRequest) $('payload').textContent = detail.rule.startsWith('C') ? timeline(detail) : JSON.stringify(detail,null,2);
     } catch { if (marker === proofRequest) $('payload').textContent = 'Impossible de récupérer les preuves.'; }
   };
   item.append(summary,treatButton(incident),button,explainButton('/incidents/'+incident.id, incident.rule+' #'+incident.id));
   list.appendChild(item);
 }
 incidentNext=data.next_cursor;$('incidents-older').hidden=!incidentNext;$('incidents-latest').hidden=!incidentBefore;
}
function incidentQuery(){const params=new URLSearchParams();if($('incident-state').value)params.set('state',$('incident-state').value);if(incidentBefore)params.set('before',incidentBefore);return params;}
$('incident-state').onchange=()=>{incidentBefore=null;refresh();};
$('incidents-older').onclick=()=>{incidentBefore=incidentNext;refresh();};$('incidents-latest').onclick=()=>{incidentBefore=null;refresh();};

function renderSource(source) {
 const where = document.createElement('a');
 where.href = 'https://github.com/' + source.repo + '/actions';
 where.target = '_blank';
 where.rel = 'noopener';
 where.textContent = source.repo;
 const badge = document.createElement('span');
 badge.className = 'badge' + (source.ok === false ? ' failure' : '');
 badge.textContent = source.message;
 $('ci-source').replaceChildren('Dépôt suivi · ', where, ' · ' + (source.workflow || 'tous les workflows') + (source.home ? '' : ' · lecture seule') + ' ', badge,
   source.checked ? ' ' + fmt(source.checked) : '');
 const form = $('ci-source-form');
 form.hidden = document.body.dataset.role !== 'mainteneur';
 // A choice being typed is not replaced by the periodic refresh.
 if (!form.contains(document.activeElement)) { $('ci-repo').value = source.repo; $('ci-workflow').value = source.workflow; }
}
$('ci-read').onclick = async event => {
 const button = event.target, error = $('ci-source-error');
 button.disabled = true;
 error.textContent = '';
 try {
   const response = await fetch('/ci/source/read', {method:'POST'});
   if (!response.ok) throw Error('Relecture impossible');
   button.textContent = 'Relecture demandée';
 } catch (err) { error.textContent = err.message; }
 finally { setTimeout(() => { button.disabled = false; button.textContent = 'Relire maintenant'; refresh(); }, 6000); }
};
$('ci-source-form').onsubmit = async event => {
 event.preventDefault();
 const button = event.target.querySelector('button'), error = $('ci-source-error');
 button.disabled = true;
 error.textContent = '';
 try {
   const response = await fetch('/ci/source', {method:'POST', headers:{'Content-Type':'application/json'}, body:JSON.stringify({repo:$('ci-repo').value, workflow:$('ci-workflow').value})});
   const result = await response.json();
   if (!response.ok) throw Error(typeof result.detail === 'string' ? result.detail : 'Choix refusé');
   document.activeElement.blur();
   renderSource(result);
   refresh();
 } catch (err) { error.textContent = err.message; }
 finally { button.disabled = false; }
};

function renderCI(items) {
 const list = $('ci-list');
 list.replaceChildren();
 if (!items.length) list.textContent = 'Aucun échec CI importé pour ce dépôt.';
 for (const item of items) {
   const article = document.createElement('article');
   const title = document.createElement('strong');
   title.textContent = item.cause;
   const meta = document.createElement('p');
   meta.textContent = [item.repo, item.branch, item.sha.slice(0, 8), 'Job · ' + item.job, 'Étape · ' + item.step].filter(Boolean).join(' · ');
   const proof = document.createElement('pre');
   proof.textContent = item.evidence;
   const meaning = document.createElement('p');
   meaning.textContent = 'Ce que cela veut dire · ' + item.meaning;
   const link = document.createElement('a');
   link.href = item.url;
   link.textContent = 'Voir la tentative sur GitHub';
   link.target = '_blank';
   link.rel = 'noopener';
   const advice = document.createElement('p');
   advice.textContent = (item.precise ? 'Correction proposée · ' : 'Action proposée · ') + item.correction;
   if (item.command) {
     // A local check for the developer; the agent never runs or applies it.
     const command = document.createElement('code');
     command.textContent = item.command;
     advice.append(document.createElement('br'), 'Commande à lancer · ', command);
   }
   const reading = document.createElement('p');
   if (item.hint) {
     // A hypothesis of the fine-tuned model: the diagnosis above stays the reference.
     // Its confidence in the line is not shown: on unseen repositories, sure readings were right no more often.
     const h = item.hint;
     reading.textContent = 'Modèle affiné · erreur probable à la ligne ' + h.line + ' · ' + h.excerpt
       + (h.family ? ' · type probable : ' + h.family : '')
       + (/^Ligne \d+ (?!.*dernière ligne affichée)/.test(item.evidence) && parseInt(item.evidence.slice(6)) !== h.line ? ' · avis différent du diagnostic, qui fait référence' : '');
   }
   reading.hidden = !item.hint;
   article.append(title, meta, proof, meaning, advice, reading);
   if (item.others.length) article.append(otherJobs(item.others));
   article.append(link, explainButton('/ci/incidents/'+item.run_id+'/'+item.attempt, 'CI #'+item.run_id+' · tentative '+item.attempt));
   const action = document.createElement('div');
   if (item.decision) {
     const d = item.decision;
     action.textContent = [d.operator, fmt(d.decided), d.message, d.conclusion && 'Résultat GitHub · '+d.conclusion].filter(Boolean).join(' · ');
   } else if (!item.rerunnable) {
     action.textContent = 'Dépôt suivi en lecture seule : aucune relance possible depuis DevSec.';
   } else if (document.body.dataset.role !== 'mainteneur') {
     // The server refuses the decision anyway; the operator sees why no button is offered.
     action.textContent = 'Relance possible · décision réservée au mainteneur.';
   } else {
     for (const [choice,label] of [['approve','Autoriser la relance'],['refuse','Refuser']]) {
       const button = document.createElement('button');
       button.className = 'subtle';
       button.textContent = label;
       button.onclick = async () => {
         const target = item.repo+' · '+item.branch+' · '+item.sha.slice(0,8)+' · tentative '+item.attempt;
         if (!window.confirm(label+' pour '+target+' ?')) return;
         button.disabled = true;
         try {
           const response = await fetch('/ci/incidents/'+item.run_id+'/'+item.attempt+'/rerun/'+choice, {method:'POST'});
           const result = await response.json();
           if (!response.ok) throw Error(result.detail || 'Action indisponible');
           action.textContent = result.message;
           refresh();
         } catch (err) { window.alert(err.message); button.disabled = false; }
       };
       action.append(button,' ');
     }
   }
   article.appendChild(action);
   list.appendChild(article);
 }
}

// The other failed jobs of the same run: the card describes the first one.
function otherJobs(jobs) {
 const box = document.createElement('details'), title = document.createElement('summary'), list = document.createElement('ul');
 title.textContent = jobs.length === 1 ? '1 autre job en échec' : jobs.length + ' autres jobs en échec';
 for (const job of jobs) {
   const line = document.createElement('li');
   line.textContent = job.category === 'same' ? job.job + ' · même étape en échec que le job précédent de ce nom'
     : [job.job, job.step && 'Étape · ' + job.step, job.cause || 'Journal de ce job non lu', job.evidence, job.correction && 'Correction proposée · ' + job.correction].filter(Boolean).join(' · ');
   list.appendChild(line);
 }
 box.append(title, list);
 return box;
}

function renderDeployments(data) {
 const states = {success: 'Santé vérifiée', failure: 'Incident de déploiement', error: 'Incident de déploiement',
                 pending: 'En attente', queued: 'En file', in_progress: 'En cours', inactive: 'Inactif'};
 $('last-healthy').textContent = data.last_healthy_sha ? 'Dernière version vérifiée · ' + data.last_healthy_sha : '';
 const list = $('deployments');
 list.replaceChildren();
 if (!data.items.length) list.textContent = 'Aucun déploiement de test importé.';
 for (const item of data.items) {
   const row = document.createElement('p');
   row.textContent = [states[item.state] || item.state, item.environment, item.sha.slice(0, 8), fmt(item.updated)].join(' · ');
   if (item.incident) row.append(' ', explainButton('/deployments/'+item.id, 'Déploiement #'+item.id));
   list.appendChild(row);
 }
}

function timeline(detail) {
 const lines = [detail.explanation, ''];
 for (const event of detail.evidence) {
   const kind = event.event_type.startsWith('auth.') ? 'Connexion ' + eventLabel(event).toLowerCase() : eventLabel(event);
   const session = event.session_id || event.actor && event.actor.session_id;
   lines.push([fmt(event.event_time), kind, eventTarget(event) === '—' ? '' : eventTarget(event), session, 'IP ' + (event.source_ip || 'inconnue')].filter(Boolean).join(' · '));
 }
 return lines.join('\n');
}

let explanationRequest = 0;
function explainButton(path, label) {
 const button = document.createElement('button');
 button.className = 'subtle';
 button.textContent = 'Expliquer avec l’IA';
 button.onclick = async () => {
   const current = ++explanationRequest;
   const output = $('explanation-output');
   inspectSection('explanation-panel', 'Explication · ' + label);
   output.textContent = 'Analyse du dossier par le modèle local… Sans carte graphique, compter une à deux minutes.';
   try {
     const response = await fetch(path + '/explanation', {method:'POST'});
     if (response.status === 401) { location.href = '/login'; return; }
     if (!response.ok) throw Error();
     const data = await response.json();
     if (current !== explanationRequest) return;
     const source = data.source === 'llm' ? 'Modèle local · ' + data.model
       : 'Explication de DevSec, sans l’IA · ' + data.reason + (data.command ? '\nCommande à lancer · ' + data.command : '');
     output.textContent = [source, 'Ce qui s’est passé · ' + data.resume, ...(data.complement ? ['Relevé par DevSec dans le journal · ' + data.complement] : []), 'Cause probable · ' + data.hypothese,
       'À faire · ' + data.recommandation, 'Preuves citées',
       ...data.references.map(ref => ref + ' · ' + data.evidence[ref])].join('\n\n');
   } catch {
     if (current === explanationRequest) output.textContent = 'Impossible de charger la fiche. Les preuves restent consultables.';
   }
 };
 return button;
}

async function refreshTraffic() {
 try {
   const data = await get('/traffic/windows');
   if (!changed('traffic', data)) return;
   const list = $('traffic-windows');
   list.replaceChildren();
   if (!data.items.length) trafficMessage(list, 'En attente d’une première minute de trafic analysée.');
   for (const item of data.items) {
     const row = document.createElement('tr'), button = document.createElement('button');
     cell(row,fmt(item.minute)); cell(row,item.source_ip+' · '+item.service);
     const verdict = document.createElement('span');
     verdict.className = 'badge' + (item.atypical ? ' failure' : '');
     verdict.textContent = item.atypical ? 'Atypique' : 'Normale';
     cell(row,'').appendChild(verdict);
     for (const value of [item.score.toFixed(4),item.requests,item.routes,item.errors]) cell(row,value);
     button.textContent = 'Voir les logs';
     button.className = 'subtle';
     button.onclick = () => showTrafficEvents(item, 0);
     cell(row,'').appendChild(button);
     list.appendChild(row);
   }
 } catch { snapshots.delete('traffic'); trafficMessage($('traffic-windows'), 'Analyse du trafic indisponible.'); }
}
function trafficMessage(list, message) {
 const row = document.createElement('tr');
 cell(row,message).colSpan = 8;
 list.replaceChildren(row);
}
let trafficRequest = 0;
async function showTrafficEvents(item, after) {
 const request = ++trafficRequest, more = $('traffic-more');
 more.hidden = true;
 inspectSection('traffic-proof', 'Fenêtre du ' + fmt(item.minute) + ' · ' + item.source_ip);
 if (!after) $('traffic-events').textContent = '';
 try {
   const data = await get('/traffic/windows/'+item.id+'/events?after='+after);
   if (request !== trafficRequest) return;
   for (const event of data.items) {
     $('traffic-events').textContent += '#' + event.id + ' · ' + fmt(event.event_time) + ' · ' + event.method + ' ' + event.path + ' · HTTP ' + event.status_code + '\n';
   }
   more.hidden = !data.next_cursor;
   more.onclick = () => showTrafficEvents(item, data.next_cursor);
 } catch { if (request === trafficRequest) $('traffic-events').textContent += 'Chargement des logs indisponible.'; }
}
refreshTraffic();
setInterval(refreshTraffic, 30000);
