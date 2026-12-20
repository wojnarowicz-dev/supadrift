'use strict';

// Czy strona mowi prawde o narzedziu.
//
// TEGO NIE BYLO W OGOLE. Trzy siostrzane narzedzia maja warstwe, ktora
// wykonuje kazde polecenie pokazane w README i porownuje wynik z tym, co
// strona obiecuje. Tutaj nie bylo nic — a README to jedyna rzecz, ktora
// czlowiek czyta PRZED uruchomieniem czegokolwiek.
//
// ZACZYNAMY OD NAJPIERWSZEJ LINII, KTORA KTOKOLWIEK WPISUJE: `npx supadrift`.
// Zla nazwa pakietu wysyla czytelnika do cudzego pakietu albo donikad, i zaden
// przebieg lokalny tego nie pokaze — bo lokalnie nazwa pakietu nie jest w ogole
// uzywana.
//
// CZEGO TA WARSTWA NIE ROBI: nie uruchamia polecen, ktore potrzebuja ZYWEJ
// bazy. To narzedzie porownuje migracje z prawdziwym Postgresem, wiec
// wiekszosc przykladow ze strony wymaga polaczenia, ktorego test nie ma prawa
// zakladac. Sprawdzane jest to, co da sie sprawdzic bez bazy, i jest to
// napisane wprost, zeby nikt nie wzial tej warstwy za pelne pokrycie.

const test = require('node:test');
const assert = require('node:assert');
const fs = require('fs');
const path = require('path');
const { spawnSync } = require('child_process');

const ROOT = path.join(__dirname, '..');
const BIN = path.join(ROOT, 'bin', 'supadrift.js');
const pkg = JSON.parse(fs.readFileSync(path.join(ROOT, 'package.json'), 'utf8'));

const PAGES = ['README.md', 'README.pl.md', 'docs/reference.md', 'skills/supadrift/SKILL.md']
  .filter((f) => fs.existsSync(path.join(ROOT, f)));

// `npx <nazwa>` — nazwa pakietu i to, co po niej stoi.
const NPX = /\bnpx\s+([a-z0-9@._-]+)([^\n`]*)/gi;

function npxLines(text) {
  return [...text.matchAll(NPX)].map((m) => ({
    pkg: m[1],
    // KROPKA NA KONCU BYWA ARGUMENTEM, NIE INTERPUNKCJA. Kropka przyklejona do
    // slowa konczy zdanie; kropka stojaca sama to katalog. Pomylenie tych
    // dwoch rzeczy w siostrzanym narzedziu sprawilo, ze bramka uruchamiala
    // gola podkomende, dostawala kod 2 i nazywala to przejsciem.
    rest: (m[2] || '')
      .replace(/(?<=[A-Za-z0-9])[.,;:]$/, '')
      .replace(/[,;:]$/, '')
      .trim(),
  }));
}

test('kazda strona ma linie npx', () => {
  assert.ok(PAGES.length > 0, 'nie ma zadnego README');
  for (const page of PAGES) {
    const lines = npxLines(fs.readFileSync(path.join(ROOT, page), 'utf8'));
    assert.ok(lines.length > 0, page + ': ani jednej linii npx');
  }
});

test('npx na stronie nazywa TEN pakiet', () => {
  for (const page of PAGES) {
    const lines = npxLines(fs.readFileSync(path.join(ROOT, page), 'utf8'));
    for (const l of lines) {
      assert.equal(l.pkg.replace(/@.*$/, ''), pkg.name,
        page + ': strona mowi "npx ' + l.pkg + '", a pakiet nazywa sie ' + pkg.name);
    }
  }
});

test('published pages stay isolated from private identifiers', () => {
  const pages = [
    'README.md', 'README.pl.md', 'docs/reference.md', 'docs/demo.svg', 'CHANGELOG.md',
    'skills/supadrift/SKILL.md', '.claude-plugin/plugin.json', '.claude-plugin/marketplace.json',
    '.github/workflows/release.yml', 'package.json',
  ];
  for (const page of pages) {
    const text = fs.readFileSync(path.join(ROOT, page), 'utf8');
    assert.doesNotMatch(text, /@gmail\.com/i, page + ': email address');
    assert.doesNotMatch(text, /[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}/i, page + ': email address');
    assert.doesNotMatch(text, /private project|prywatnego projektu/i, page + ': private project mention');
  }
});

test('plugin manifest version matches package.json', () => {
  const plugin = JSON.parse(fs.readFileSync(path.join(ROOT, '.claude-plugin', 'plugin.json'), 'utf8'));
  assert.equal(plugin.name, 'supadrift');
  assert.equal(plugin.version, pkg.version);
  assert.equal(plugin.license, 'MIT');
  assert.equal(plugin.author && plugin.author.name, 'wojnarowicz-dev');
  assert.equal(plugin.skills, './skills/supadrift');
  assert.ok(fs.existsSync(path.join(ROOT, 'skills', 'supadrift', 'SKILL.md')));
});

test('release workflow publishes with OIDC and no stored npm token', () => {
  const workflow = fs.readFileSync(path.join(ROOT, '.github', 'workflows', 'release.yml'), 'utf8');
  assert.match(workflow, /types:\s*\[published\]/);
  assert.match(workflow, /contents:\s*read/);
  assert.match(workflow, /id-token:\s*write/);
  assert.match(workflow, /registry-url:\s*'https:\/\/registry\.npmjs\.org'/);
  assert.match(workflow, /npm install -g npm@latest/);
  assert.match(workflow, /npm ci --ignore-scripts/);
  assert.match(workflow, /npm publish --provenance --access public/);
  assert.match(workflow, /sed -i '\/_authToken\/d'/);
  assert.match(workflow, /--tag next/);
  assert.doesNotMatch(workflow, /\$\{\{\s*secrets\./);
});

test('nazwa z npx jest kluczem w bin', () => {
  const binNames = Object.keys(pkg.bin || {});
  assert.ok(binNames.includes(pkg.name),
    'npx znajdzie pakiet i nie bedzie mial czego uruchomic; bin: ' + binNames.join(', '));
});

// PRZELACZNIKI Z LINII npx MUSZA ISTNIEC. Nie uruchamiamy calego porownania —
// to potrzebuje bazy — ale nieznany przelacznik narzedzie odrzuca od razu, bez
// laczenia sie z czymkolwiek, i to wystarczy, zeby zlapac zardzewialy przyklad.
test('przelaczniki z linii npx sa znane narzedziu', () => {
  for (const page of PAGES) {
    const lines = npxLines(fs.readFileSync(path.join(ROOT, page), 'utf8'));
    for (const l of lines) {
      const flags = l.rest.split(/\s+/).filter((a) => a.startsWith('--'));
      for (const flag of flags) {
        const r = spawnSync(process.execPath, [BIN, flag, '--migrations', __dirname],
          { cwd: ROOT, encoding: 'utf8', timeout: 60000,
            env: Object.assign({}, process.env, { SUPADRIFT_DB_URL: '' }) });
        const out = (r.stdout || '') + (r.stderr || '');
        assert.ok(!/nieznany przelacznik|unknown option|Nieznana opcja/i.test(out),
          page + ': ' + flag + ' — narzedzie go nie zna: ' + out.slice(0, 120));
      }
    }
  }
});
