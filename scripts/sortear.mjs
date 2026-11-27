// Sorteio do amigo secreto.
//   node scripts/sortear.mjs            -> sorteia e gera privado/enviar.html
//   node scripts/sortear.mjs --refazer  -> descarta o sorteio anterior e sorteia de novo
//
// Lê privado/participantes.txt. Nunca mostra quem tirou quem: o resultado só existe
// criptografado dentro de cada link. A criptografia precisa ser IDÊNTICA à do index.html.

import { readFileSync, writeFileSync, existsSync } from 'node:fs';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { dirname, join } from 'node:path';

const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..');
const ENTRADA = join(ROOT, 'privado', 'participantes.txt');
const SAIDA = join(ROOT, 'privado', 'enviar.html');

// {nome}, {link} e {senha} são substituídos para cada pessoa
// TESTE: mensagem provisória, sem link nem senha. Para o sorteio de verdade, troque por MENSAGEM_OFICIAL.
const MENSAGEM_TESTE =
`Olá, eu sou o Claude 🐙! Estou testando o envio para o amigo secreto, pode ignorar essa mensagem!`;

const MENSAGEM_OFICIAL =
`Oi, {nome}! 🎄🎁
Seu amigo secreto da família já foi sorteado!

Abra o link para descobrir quem você tirou:
{link}

Sua senha: {senha}

Não conte pra ninguém! 🤫`;

const MENSAGEM = MENSAGEM_OFICIAL;

// Como o botão abre o WhatsApp. O wa.me faz um redirecionamento que, no WhatsApp Desktop/Web,
// costuma estragar emojis; o api.whatsapp.com recebe o texto direto.
//   'api' -> api.whatsapp.com/send (app ou web, o que estiver instalado)
//   'web' -> web.whatsapp.com/send (sempre o WhatsApp Web no navegador)
//   'wame'-> wa.me (formato curto original)
const ENVIO = 'api';
function linkWhatsApp(tel, texto) {
  const t = encodeURIComponent(texto);
  if (ENVIO === 'web') return `https://web.whatsapp.com/send?phone=${tel}&text=${t}`;
  if (ENVIO === 'wame') return `https://wa.me/${tel}?text=${t}`;
  return `https://api.whatsapp.com/send?phone=${tel}&text=${t}`;
}

// ---------- criptografia (igual ao index.html) ----------
const ITER = 300000;
const enc = new TextEncoder();
const dec = new TextDecoder();
const subtle = crypto.subtle;
const b64u = b => Buffer.from(b).toString('base64url');
const normPw = p => p.normalize('NFD').replace(/[̀-ͯ]/g, '').toLowerCase().replace(/[^a-z0-9]/g, '');

async function deriveKey(pw, salt) {
  const base = await subtle.importKey('raw', enc.encode(normPw(pw)), 'PBKDF2', false, ['deriveKey']);
  return subtle.deriveKey({ name: 'PBKDF2', salt, iterations: ITER, hash: 'SHA-256' },
    base, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
}
async function seal(dono, data, pw) {
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ct = await subtle.encrypt({ name: 'AES-GCM', iv }, await deriveKey(pw, salt), enc.encode(JSON.stringify(data)));
  return [b64u(enc.encode(dono)), b64u(salt), b64u(iv), b64u(ct)].join('.');
}
async function unseal(token, pw) {
  const [, s, i, c] = token.split('.').map(x => Buffer.from(x, 'base64url'));
  return JSON.parse(dec.decode(await subtle.decrypt({ name: 'AES-GCM', iv: i }, await deriveKey(pw, s), c)));
}

// ---------- leitura do participantes.txt ----------
const norm = s => s.normalize('NFD').replace(/[̀-ͯ]/g, '').toLowerCase().trim();

function lerParticipantes(texto) {
  const pessoas = [], evitar = [];
  let site = '', atual = null, campo = null;
  for (const linha of texto.split(/\r?\n/)) {
    if (/^\s*#/.test(linha)) continue;
    const m = linha.match(/^\s*(nome|telefone|senha|pedido|evitar|site)\s*:\s*(.*)$/i);
    if (m) {
      const chave = norm(m[1]), valor = m[2].trim();
      campo = chave;
      if (chave === 'site') site = valor;
      else if (chave === 'nome') { atual = { nome: valor, telefone: '', senha: '', pedido: '' }; pessoas.push(atual); }
      else if (chave === 'evitar') {
        const par = valor.split(/\s+x\s+/i).map(s => s.trim());
        if (par.length !== 2) falhar(`"Evitar: ${valor}" precisa ser no formato "Fulano x Ciclano"`);
        evitar.push(par);
      } else if (atual) atual[chave] = valor;
      continue;
    }
    if (campo === 'pedido' && atual) atual.pedido += (atual.pedido ? '\n' : '') + linha.trimEnd();
  }
  pessoas.forEach(p => { p.pedido = p.pedido.replace(/^\s*\n|\n\s*$/g, '').trim(); });
  return { site, pessoas, evitar };
}

function falhar(msg) { console.error('✖ ' + msg); process.exit(1); }

function validar({ pessoas, evitar }) {
  if (pessoas.length < 3) falhar('São necessárias pelo menos 3 pessoas.');
  const vistos = new Set();
  for (const p of pessoas) {
    if (!p.nome) falhar('Há um "Nome:" vazio.');
    if (vistos.has(norm(p.nome))) falhar(`Nome repetido: ${p.nome}`);
    vistos.add(norm(p.nome));
    if (!normPw(p.senha)) falhar(`${p.nome} está sem senha.`);
    let tel = p.telefone.replace(/\D/g, '');
    if (tel.length === 10 || tel.length === 11) tel = '55' + tel;
    if (tel.length < 12 || tel.length > 13) falhar(`Telefone inválido para ${p.nome}: "${p.telefone}"`);
    p.telefone = tel;
  }
  const idx = new Map(pessoas.map((p, i) => [norm(p.nome), i]));
  return evitar.map(([a, b]) => {
    if (!idx.has(norm(a))) falhar(`"Evitar": não achei ninguém chamado "${a}"`);
    if (!idx.has(norm(b))) falhar(`"Evitar": não achei ninguém chamado "${b}"`);
    return [idx.get(norm(a)), idx.get(norm(b))];
  });
}

// ---------- sorteio ----------
function randInt(n) { return crypto.getRandomValues(new Uint32Array(1))[0] % n; }

// 'ciclo' -> todos numa corrente só (A→C→E→B→D→A): sem duplas que se tiram (A↔B)
//            e sem grupinhos que se fecham sozinhos (C→D→E→C).
// 'livre' -> só impede tirar a si mesmo (e as restrições "Evitar").
const MODO = 'ciclo';

function embaralhar(arr) {
  for (let i = arr.length - 1; i > 0; i--) { const j = randInt(i + 1); [arr[i], arr[j]] = [arr[j], arr[i]]; }
  return arr;
}

function sortear(n, proibidos) {
  const bloqueado = (a, b) => a === b || proibidos.some(([x, y]) => (x === a && y === b) || (x === b && y === a));
  for (let tentativa = 0; tentativa < 100000; tentativa++) {
    let alvo;
    if (MODO === 'ciclo') {
      const ordem = embaralhar([...Array(n).keys()]);
      alvo = Array(n);
      ordem.forEach((p, i) => { alvo[p] = ordem[(i + 1) % n]; });
    } else {
      alvo = embaralhar([...Array(n).keys()]);
    }
    if (alvo.every((b, a) => !bloqueado(a, b))) return alvo;
  }
  falhar('Não foi possível sortear com essas restrições. Remova algum "Evitar".');
}

// Checagem final, independente do sorteio: se algo estiver errado, nada é gerado.
function conferirSorteio(alvo, proibidos) {
  const n = alvo.length;
  const recebidos = new Set(alvo);
  if (recebidos.size !== n || ![...recebidos].every(b => Number.isInteger(b) && b >= 0 && b < n))
    falhar('Checagem falhou: alguém ficaria de fora ou seria tirado 2x. Nada foi gerado.');
  if (alvo.some((b, a) => b === a)) falhar('Checagem falhou: alguém tirou a si mesmo. Nada foi gerado.');
  if (proibidos.some(([x, y]) => alvo[x] === y || alvo[y] === x)) falhar('Checagem falhou: uma restrição "Evitar" foi violada. Nada foi gerado.');
  if (MODO === 'ciclo') {
    let passos = 0, p = 0;
    do { p = alvo[p]; passos++; } while (p !== 0 && passos <= n);
    if (passos !== n) falhar('Checagem falhou: o sorteio não formou um ciclo único. Nada foi gerado.');
  }
}

// ---------- painel de envio ----------
const esc = s => String(s).replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
const fmtTel = t => t.replace(/^55(\d{2})(\d{4,5})(\d{4})$/, '($1) $2-$3');

function painel(itens, idSorteio, site) {
  const linhas = itens.map(it => `
      <li data-id="${esc(it.id)}">
        <div class="who"><strong>${esc(it.nome)}</strong><span>${esc(fmtTel(it.telefone))}</span></div>
        <a class="btn" href="${esc(it.wa)}" target="_blank" rel="noopener">Enviar no WhatsApp</a>
      </li>`).join('');
  return `<!doctype html>
<html lang="pt-BR">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Enviar Amigo Secreto</title>
<style>
  :root { --bg:#f6f1ea; --surface:#fff; --ink:#22212b; --muted:#6b6878; --line:#e6e0d8; --wa:#1f9e57; --ok:#1f7a45; }
  @media (prefers-color-scheme: dark) { :root:not([data-theme="light"]) { --bg:#13141c; --surface:#1d1f2b; --ink:#f1f0f5; --muted:#a3a1b3; --line:#2f3142; --wa:#25a862; --ok:#5fd394; } }
  :root[data-theme="dark"] { --bg:#13141c; --surface:#1d1f2b; --ink:#f1f0f5; --muted:#a3a1b3; --line:#2f3142; --wa:#25a862; --ok:#5fd394; }
  * { box-sizing: border-box; }
  body { margin:0; background:var(--bg); color:var(--ink); font:16px/1.5 system-ui,-apple-system,"Segoe UI",Roboto,sans-serif; padding:24px 16px; }
  main { max-width:560px; margin:0 auto; }
  h1 { font-size:22px; margin:0 0 4px; }
  .sub { color:var(--muted); margin:0 0 16px; font-size:14px; }
  .progress { font-weight:600; margin:0 0 12px; }
  ul { list-style:none; margin:0; padding:0; display:flex; flex-direction:column; gap:8px; }
  li { display:flex; align-items:center; justify-content:space-between; gap:12px; background:var(--surface); border:1px solid var(--line); border-radius:12px; padding:12px 14px; }
  .who { display:flex; flex-direction:column; min-width:0; }
  .who span { color:var(--muted); font-size:14px; }
  .btn { flex-shrink:0; background:var(--wa); color:#fff; text-decoration:none; font-weight:600; font-size:14px; padding:9px 14px; border-radius:10px; }
  li.sent .btn { background:transparent; color:var(--ok); border:1px solid var(--line); }
  li.sent .btn::before { content:"✔ "; }
  .reset { margin-top:16px; background:none; border:0; color:var(--muted); text-decoration:underline; cursor:pointer; font:inherit; font-size:14px; }
  .warn { margin-top:20px; font-size:13px; color:var(--muted); border-top:1px solid var(--line); padding-top:12px; }
</style>
</head>
<body>
<main>
  <h1>🎁 Enviar amigo secreto</h1>
  <p class="sub">Sorteio de ${esc(new Date().toLocaleString('pt-BR'))} · ${itens.length} pessoas${site ? '' : ' · <b>links locais (teste)</b>'}</p>
  <p class="progress" id="progress"></p>
  <ul id="list">${linhas}
  </ul>
  <button class="reset" id="reset">Desmarcar todos</button>
  <p class="warn">Cada botão abre a conversa com a mensagem pronta; é só apertar enviar no WhatsApp.
  Depois de enviar, mande também uma mensagem neutra (ex.: "🎄") para a prévia da conversa não mostrar a senha.
  Não rode o sorteio de novo depois de enviar, ou os links antigos deixam de valer como resultado.</p>
</main>
<script>
  const KEY = 'amigo-secreto-enviados-${idSorteio}';
  const load = () => { try { return new Set(JSON.parse(localStorage.getItem(KEY) || '[]')); } catch { return new Set(); } };
  const save = s => { try { localStorage.setItem(KEY, JSON.stringify([...s])); } catch {} };
  const items = [...document.querySelectorAll('#list li')];
  function render() {
    const s = load();
    items.forEach(li => li.classList.toggle('sent', s.has(li.dataset.id)));
    document.getElementById('progress').textContent = s.size + ' de ' + items.length + ' enviados';
  }
  items.forEach(li => li.querySelector('.btn').addEventListener('click', () => { const s = load(); s.add(li.dataset.id); save(s); render(); }));
  document.getElementById('reset').addEventListener('click', () => { save(new Set()); render(); });
  render();
</script>
</body>
</html>
`;
}

// ---------- prévia (sem sorteio) ----------
// node scripts/sortear.mjs --previa -> privado/previa.html com um link por pessoa mostrando
// o PRÓPRIO nome e pedido dela, com a senha REAL dela. Não sorteia nem mexe no enviar.html.
// Serve para testar senhas e a formatação dos pedidos.
if (process.argv.includes('--previa')) {
  const dados = lerParticipantes(readFileSync(ENTRADA, 'utf8'));
  validar(dados); // mesmas checagens do sorteio (senha, telefone, nomes, "Evitar")
  const base = (dados.site ? dados.site.replace(/#.*$/, '').replace(/\/?$/, '/') : pathToFileURL(join(ROOT, 'index.html')).href) + '#';
  const com = dados.pessoas.filter(p => p.pedido), sem = dados.pessoas.filter(p => !p.pedido);
  const linhas = [];
  for (const p of com) {
    const link = base + await seal(p.nome, { nome: p.nome, lista: p.pedido }, p.senha);
    linhas.push(`<li><strong>${esc(p.nome)}</strong><span>senha <b>${esc(p.senha)}</b></span><a href="${esc(link)}" target="_blank" rel="noopener">Ver como fica</a></li>`);
  }
  const html = `<!doctype html><html lang="pt-BR"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>Prévia dos pedidos</title>
<style>
:root{--bg:#f6f1ea;--surface:#fff;--ink:#22212b;--muted:#6b6878;--line:#e6e0d8;--accent:#c8372d}
@media (prefers-color-scheme:dark){:root:not([data-theme="light"]){--bg:#13141c;--surface:#1d1f2b;--ink:#f1f0f5;--muted:#a3a1b3;--line:#2f3142;--accent:#e5534b}}
:root[data-theme="dark"]{--bg:#13141c;--surface:#1d1f2b;--ink:#f1f0f5;--muted:#a3a1b3;--line:#2f3142;--accent:#e5534b}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--ink);font:16px/1.5 system-ui,-apple-system,"Segoe UI",Roboto,sans-serif;padding:24px 16px}
main{max-width:560px;margin:0 auto}h1{font-size:22px;margin:0 0 4px}.sub{color:var(--muted);font-size:14px;margin:0 0 16px}
ul{list-style:none;margin:0;padding:0;display:flex;flex-direction:column;gap:8px}
li{display:flex;align-items:center;gap:12px;background:var(--surface);border:1px solid var(--line);border-radius:12px;padding:12px 14px}
li strong{flex:1;min-width:0}li span{color:var(--muted);font-size:13px}
li a{background:var(--accent);color:#fff;text-decoration:none;font-weight:600;font-size:14px;padding:8px 12px;border-radius:10px;white-space:nowrap}
</style></head><body><main>
<h1>👀 Prévia dos pedidos</h1>
<p class="sub">Sem sorteio: cada link mostra o nome e o pedido da própria pessoa. Cada link abre com a senha real da pessoa (coluna ao lado).</p>
<ul>${linhas.join('')}</ul>
${sem.length ? `<p class="sub" style="margin-top:16px">Ainda sem pedido: ${esc(sem.map(p => p.nome).join(', '))}</p>` : ''}
</main></body></html>`;
  writeFileSync(join(ROOT, 'privado', 'previa.html'), html, 'utf8');
  console.log(`✔ Prévia gerada para ${com.length} pessoa(s).${sem.length ? ` Sem pedido: ${sem.map(p => p.nome).join(', ')}.` : ''}`);
  console.log('  Abra: privado/previa.html');
  process.exit(0);
}

// ---------- principal ----------
if (existsSync(SAIDA) && !process.argv.includes('--refazer')) {
  falhar('Já existe um sorteio em privado/enviar.html.\n  Se ainda não enviou nada e quer sortear de novo: node scripts/sortear.mjs --refazer');
}
if (!existsSync(ENTRADA)) falhar('Não encontrei privado/participantes.txt');

const dados = lerParticipantes(readFileSync(ENTRADA, 'utf8'));
const proibidos = validar(dados);
const { pessoas } = dados;
const base = (dados.site ? dados.site.replace(/#.*$/, '').replace(/\/?$/, '/') : pathToFileURL(join(ROOT, 'index.html')).href) + '#';

const alvo = sortear(pessoas.length, proibidos);
conferirSorteio(alvo, proibidos);
const idSorteio = Date.now().toString(36);
const itens = [];
for (let a = 0; a < pessoas.length; a++) {
  const quem = pessoas[a], tirou = pessoas[alvo[a]];
  const token = await seal(quem.nome, { nome: tirou.nome, lista: tirou.pedido }, quem.senha);
  // confere que o link abre com a senha certa (sem exibir o resultado)
  const teste = await unseal(token, quem.senha);
  if (teste.nome !== tirou.nome) falhar('Falha ao verificar a criptografia. Nada foi gerado.');
  const link = base + token;
  const texto = MENSAGEM.replaceAll('{nome}', quem.nome.split(' ')[0]).replaceAll('{link}', link).replaceAll('{senha}', quem.senha);
  itens.push({ id: idSorteio + '-' + a, nome: quem.nome, telefone: quem.telefone, wa: linkWhatsApp(quem.telefone, texto) });
}

writeFileSync(SAIDA, painel(itens, idSorteio, dados.site), 'utf8');
const semPedido = pessoas.filter(p => !p.pedido).map(p => p.nome);
console.log(`✔ Sorteio feito para ${pessoas.length} pessoas${proibidos.length ? ` (${proibidos.length} restrição(ões))` : ''}.`);
if (semPedido.length) console.log(`  Atenção, sem pedido: ${semPedido.join(', ')}`);
if (!dados.site) console.log('  Links apontam para o index.html local (preencha "Site:" para o GitHub Pages).');
console.log('  Abra: privado/enviar.html');
