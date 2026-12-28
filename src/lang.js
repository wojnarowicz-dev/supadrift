'use strict';

// CLI language: English by default, Polish via --lang pl or a pl* locale.
// Locale precedence is POSIX: LC_ALL, then LC_MESSAGES, then LANG.
// When --lang is repeated, the last valid flag wins, matching parseArgs.
// Every --lang occurrence is checked: a missing value, a value that starts
// with '-', or a value other than en/pl is rejected even if a later --lang
// is valid. parseArgs reads the same tokens through readLangFlag.
//
// Help is the first screen a visitor reads. It used to be Polish-only, without
// diacritics, while the README and the repository description were English.
// This module covers --help and CLI error messages. The drift report in
// src/report.js follows the same language.

/** @typedef {import('./types').Lang} Lang */

/**
 * @param {string[]} argv
 * @param {number} i
 * @returns {{ missing?: boolean, value?: string, nextIndex: number } | null}
 */
function readLangFlag(argv, i) {
  const a = argv[i];
  if (a === '--lang') {
    const v = argv[i + 1];
    if (v === undefined || String(v).startsWith('-')) {
      return { missing: true, nextIndex: i };
    }
    return { value: String(v).toLowerCase(), nextIndex: i + 1 };
  }
  if (typeof a === 'string' && a.startsWith('--lang=')) {
    const raw = a.slice('--lang='.length);
    if (raw === '') return { missing: true, nextIndex: i };
    return { value: String(raw).toLowerCase(), nextIndex: i };
  }
  return null;
}

/**
 * @param {string[]} argv
 * @returns {{ missing?: boolean, value?: string } | null}
 */
function langFromArgv(argv) {
  let found = null;
  let problem = null;
  for (let i = 0; i < argv.length; i++) {
    const got = readLangFlag(argv, i);
    if (!got) continue;
    i = got.nextIndex;
    if (got.missing) {
      if (!problem) problem = { missing: true };
    } else if (got.value !== 'en' && got.value !== 'pl') {
      if (!problem) problem = { value: got.value };
    } else {
      found = { value: got.value };
    }
  }
  return problem || found;
}

/**
 * @param {string[] | undefined} argv
 * @param {NodeJS.ProcessEnv | undefined} env
 * @returns {Lang}
 */
function detectLang(argv, env) {
  const fromArg = langFromArgv(argv || []);
  if (fromArg && fromArg.value) return fromArg.value === 'pl' ? 'pl' : 'en';
  if (fromArg && fromArg.missing) return 'en';
  const locale = String((env && (env.LC_ALL || env.LC_MESSAGES || env.LANG)) || '');
  return /^pl/i.test(locale) ? 'pl' : 'en';
}

/**
 * @param {string[] | undefined} argv
 * @returns {string | null}
 */
function invalidLang(argv) {
  const fromArg = langFromArgv(argv || []);
  if (!fromArg) return null;
  if (fromArg.missing) return '';
  if (typeof fromArg.value === 'string' && fromArg.value !== 'en' && fromArg.value !== 'pl') {
    return fromArg.value;
  }
  return null;
}

const S = {
  unknownOption: {
    en: 'unknown option: {0}',
    pl: 'nieznana opcja: {0}',
  },
  unexpectedPositional: {
    en: 'unexpected positional argument: (content omitted)',
    pl: 'nieoczekiwany argument pozycyjny: (treść pominięta)',
  },
  optionNeedsValue: {
    en: 'option {0} requires a value',
    pl: 'opcja {0} wymaga wartości',
  },
  langNeedsValue: {
    en: 'option --lang requires a value (en or pl)',
    pl: 'opcja --lang wymaga wartości (en albo pl)',
  },
  langUnknown: {
    en: 'unknown language (supported: en, pl)',
    pl: 'nieznany język (obsługiwane: en, pl)',
  },
  sarifPathOutside: {
    en: 'path is outside the base directory, GitHub will not match it: {0}',
    pl: 'ścieżka poza katalogiem bazowym, GitHub jej nie dopasuje: {0}',
  },
  configUnreadable: {
    en: 'could not read {0}',
    pl: 'nie udało się odczytać {0}',
  },
  configJsonPosition: {
    en: ' (JSON error at position {0})',
    pl: ' (błąd JSON na pozycji {0})',
  },
  configJsonInvalid: {
    en: ' (invalid JSON)',
    pl: ' (niepoprawny JSON)',
  },
  configMissing: {
    en: 'config file not found: {0}',
    pl: 'nie znaleziono pliku konfiguracyjnego: {0}',
  },
  migrationsMissing: {
    en: 'Could not find a migrations directory.\n'
      + 'Point at one: supadrift --migrations <dir>\n'
      + 'Looked in: {0}',
    pl: 'Nie znaleziono katalogu z migracjami.\n'
      + 'Wskaż go: supadrift --migrations <katalog>\n'
      + 'Szukano w: {0}',
  },
  noConnection: {
    en: 'No connection address.\n\n'
      + 'supadrift reads it ONLY from an environment variable or from .env —\n'
      + 'never from an argument, because arguments end up in shell history and CI logs.\n\n'
      + 'Set one of:  {0}\n\n'
      + '  PowerShell:  $env:SUPADRIFT_DB_URL = "postgresql://..."\n'
      + '  bash:        export SUPADRIFT_DB_URL="postgresql://..."\n'
      + '  or put it in .env next to the project\n\n'
      + 'Prefer a read-only role — README describes how to create one\n'
      + 'in the "Connecting" section. The service key is not required.\n\n'
      + 'A path with no password at all, if the project is linked in the CLI:\n'
      + '  supadrift --via-cli',
    pl: 'Brak adresu połączenia.\n\n'
      + 'supadrift czyta go WYŁĄCZNIE ze zmiennej środowiskowej albo z .env —\n'
      + 'nigdy z argumentu, bo argument zostaje w historii powłoki i w logach CI.\n\n'
      + 'Ustaw jedną z:  {0}\n\n'
      + '  PowerShell:  $env:SUPADRIFT_DB_URL = "postgresql://..."\n'
      + '  bash:        export SUPADRIFT_DB_URL="postgresql://..."\n'
      + '  albo wpisz ją do .env obok projektu\n\n'
      + 'Najlepiej wskaż rolę tylko do odczytu — jak ją założyć, opisuje README\n'
      + 'w sekcji „Połączenie”. Klucz serwisowy nie jest do tego potrzebny.\n\n'
      + 'Alternatywa zupełnie bez hasła, jeśli masz zalinkowany projekt w CLI:\n'
      + '  supadrift --via-cli',
  },
  hiddenCliTarget: {
    en: 'Supabase CLI (--linked) -> (hidden, fingerprint {0})',
    pl: 'Supabase CLI (--linked) -> (ukryty, odcisk {0})',
  },
  hiddenDirectTarget: {
    en: 'direct connection -> (hidden, fingerprint {0})',
    pl: 'połączenie bezpośrednie -> (ukryty, odcisk {0})',
  },
  credentialInArgv: {
    en: 'A command-line argument contains {0}.\n'
      + 'supadrift refuses it: arguments end up in shell history,\n'
      + 'in the CI log, and in the process list visible to other users.\n\n'
      + 'Pass it as an environment variable or in .env:\n'
      + '  SUPADRIFT_DB_URL=postgresql://...\n\n'
      + 'If this key was already used as an argument, treat it as disclosed\n'
      + 'and rotate it. Clear the shell history as well.',
    pl: 'W argumentach wiersza poleceń jest {0}.\n'
      + 'supadrift tego nie przyjmuje: argumenty trafiają do historii powłoki,\n'
      + 'do logu CI i do listy procesów widocznej dla innych użytkowników.\n\n'
      + 'Podaj to zmienną środowiskową albo w pliku .env:\n'
      + '  SUPADRIFT_DB_URL=postgresql://...\n\n'
      + 'Jeśli ten klucz był już użyty w argumencie, uznaj go za ujawniony\n'
      + 'i wymień go. Wyczyść też historię powłoki.',
  },
  credPostgresUrl: {
    en: 'a Postgres connection address',
    pl: 'adres połączenia do Postgresa',
  },
  credServiceKey: {
    en: 'a Supabase service key',
    pl: 'klucz serwisowy Supabase',
  },
  credAccessToken: {
    en: 'a Supabase access token',
    pl: 'token dostępowy Supabase',
  },
  credJwt: {
    en: 'a JWT token',
    pl: 'token JWT',
  },
  migrationsUnreadable: {
    en: 'cannot read migrations directory: {0}\n{1}',
    pl: 'nie da się odczytać katalogu migracji: {0}\n{1}',
  },
  migrationsEmpty: {
    en: 'directory contains no .sql file at all: {0}\n\n'
      + 'An empty expected image compared against a database would produce a result\n'
      + 'that must not be trusted, so supadrift stops here. Check the --migrations path.',
    pl: 'katalog nie zawiera ani jednego pliku .sql: {0}\n\n'
      + 'Pusty obraz oczekiwany porównany z bazą dałby wynik, któremu nie wolno\n'
      + 'ufać, więc supadrift woli się tu zatrzymać. Sprawdź ścieżkę --migrations.',
  },
  asOfFiltersAll: {
    en: '--as-of {0} filters out ALL {1} migrations.\n'
      + 'There is nothing to build an expected image from.',
    pl: '--as-of {0} odsiewa WSZYSTKIE {1} migracji.\n'
      + 'Nie ma z czego zbudować obrazu oczekiwanego.',
  },
  damagedMigrations: {
    en: 'could not reliably read {0} migration(s):\n\n{1}\n\n'
      + 'supadrift will NOT print a report from an incomplete image. Zero findings\n'
      + 'with an unread migration would mean "I could not check", not "clean" —\n'
      + 'and that is the worst possible result this tool can produce.',
    pl: 'nie udało się wiarygodnie odczytać {0} migracji:\n\n{1}\n\n'
      + 'supadrift NIE wypisze raportu na niepełnym obrazie. Zero rozjazdów\n'
      + 'przy nieprzeczytanej migracji znaczyłoby „nie umiem sprawdzić”, a nie\n'
      + '„czysto” — i tak właśnie brzmi najgorszy możliwy wynik tego narzędzia.',
  },
  damagedLine: {
    en: 'line {0}',
    pl: 'wiersz {0}',
  },
  damagedEof: {
    en: 'at end of file',
    pl: 'na końcu pliku',
  },
  nulByte: {
    en: 'file contains a 0x00 byte',
    pl: 'plik zawiera bajt 0x00',
  },
  sarifWritten: {
    en: 'SARIF written to: {0}  ({1} findingCount)',
    pl: 'SARIF zapisany do: {0}  ({1} findingCount)',
  },
  fixWritten: {
    en: 'Repair migration written to: {0}',
    pl: 'Migracja naprawcza zapisana do: {0}',
  },
  repairHeading: {
    en: 'REPAIR MIGRATION (paste it — supadrift does NOT apply it)',
    pl: 'MIGRACJA NAPRAWCZA (do wklejenia — supadrift jej NIE stosuje)',
  },
  summaryLine: {
    en: 'summary: actionable={0}  explained={1}  notApplicable={2}  unreachable={3}',
    pl: 'podsumowanie: doDecyzji={0}  wyjasnione={1}  nieDotyczy={2}  nieodczytane={3}',
  },
  setAsideCount: {
    en: '   set aside by exception lists: {0}',
    pl: '   odłożone przez listy wyjątków: {0}',
  },
  setAsideMore: {
    en: '     ... and {0} more',
    pl: '     ... i {0} więcej',
  },
  fatalUnhandled: {
    en: 'unhandled error',
    pl: 'błąd nieobsłużony',
  },
  fatalRejection: {
    en: 'unhandled rejection',
    pl: 'odrzucona obietnica',
  },
  supabaseMissing: {
    en: 'Could not find the `supabase` program on PATH.\n'
      + 'Install the Supabase CLI or set the path: SUPADRIFT_SUPABASE_BIN=...\n'
      + 'Without the CLI: set SUPADRIFT_DB_URL and run without --via-cli.',
    pl: 'Nie znaleziono programu `supabase` w PATH.\n'
      + 'Zainstaluj Supabase CLI albo wskaż ścieżkę: SUPADRIFT_SUPABASE_BIN=...\n'
      + 'Alternatywa bez CLI: ustaw SUPADRIFT_DB_URL i uruchom bez --via-cli.',
  },
  supabaseNotFound: {
    en: 'could not find the supabase program',
    pl: 'nie znaleziono programu supabase',
  },
  supabaseQueryFailed: {
    en: 'supabase db query exited with code {0}\n{1}',
    pl: 'supabase db query zakończyło się kodem {0}\n{1}',
  },
  supabaseNoJson: {
    en: 'supabase db query returned no JSON',
    pl: 'supabase db query nie zwróciło JSON-a',
  },
  supabaseBadJson: {
    en: 'could not parse the supabase db query response: {0}',
    pl: 'nie udało się odczytać odpowiedzi supabase db query: {0}',
  },
  supabaseNoRows: {
    en: 'supabase db query response contains no rows',
    pl: 'odpowiedź supabase db query nie zawiera wierszy',
  },
  pgMissing: {
    en: 'The `pg` package is missing. Install it in the supadrift directory:\n'
      + '  npm install\n\n'
      + 'Or use the password-free path if the project is linked in the Supabase CLI:\n'
      + '  supadrift --via-cli',
    pl: 'Brakuje pakietu `pg`. Zainstaluj go w katalogu supadrift:\n'
      + '  npm install\n\n'
      + 'Albo użyj ścieżki bez hasła, jeśli masz zalinkowany projekt w Supabase CLI:\n'
      + '  supadrift --via-cli',
  },
  sslCaUnreadable: {
    en: 'cannot read the CA certificate named by SUPADRIFT_SSL_CA:\n'
      + '  {0}\n'
      + '  {1}\n\n'
      + 'The path must point at a .crt or .pem file downloaded from the Supabase dashboard\n'
      + '(Settings -> Database -> SSL Configuration).',
    pl: 'nie da się odczytać certyfikatu CA wskazanego przez SUPADRIFT_SSL_CA:\n'
      + '  {0}\n'
      + '  {1}\n\n'
      + 'Ścieżka musi wskazywać plik .crt albo .pem pobrany z panelu Supabase\n'
      + '(Settings -> Database -> SSL Configuration).',
  },
  sslCaNotPem: {
    en: 'the file named by SUPADRIFT_SSL_CA does not look like a PEM certificate\n'
      + '  {0}\n'
      + 'Expected header: -----BEGIN CERTIFICATE-----',
    pl: 'plik wskazany przez SUPADRIFT_SSL_CA nie wygląda na certyfikat PEM\n'
      + '  {0}\n'
      + 'Oczekiwany nagłówek: -----BEGIN CERTIFICATE-----',
  },
  pgAsyncError: {
    en: 'connection reported an error: ',
    pl: 'połączenie zgłosiło błąd: ',
  },
  readOnlySelect: {
    en: 'supadrift sends only SELECT; rejected a query that starts otherwise',
    pl: 'supadrift wysyła wyłącznie SELECT; odrzucono zapytanie zaczynające się inaczej',
  },
  readOnlyOne: {
    en: 'supadrift sends one statement at a time; rejected a query with multiple statements',
    pl: 'supadrift wysyła jedną instrukcję na raz; odrzucono zapytanie z wieloma instrukcjami',
  },
  readOnlyWord: {
    en: 'supadrift does not send queries containing the word {0}',
    pl: 'supadrift nie wysyła zapytań zawierających słowo {0}',
  },
  initExists: {
    en: '.github/workflows/supadrift.yml already exists. Re-run with --force to overwrite.',
    pl: '.github/workflows/supadrift.yml już istnieje. Uruchom ponownie z --force, aby nadpisać.',
  },
  initWrote: {
    en: 'Wrote .github/workflows/supadrift.yml',
    pl: 'Zapisano .github/workflows/supadrift.yml',
  },
};

/**
 * @param {string} lang
 * @param {string} key
 * @param {...unknown} args
 * @returns {string}
 */
function t(lang, key, ...args) {
  const table = /** @type {Record<string, { en: string, pl: string }>} */ (S);
  const entry = table[key];
  if (!entry) return '[[' + key + ']]';
  let out = lang === 'pl' ? entry.pl : entry.en;
  args.forEach((a, i) => { out = out.split('{' + i + '}').join(String(a)); });
  return out;
}

/**
 * @param {string} lang
 * @returns {string}
 */
function helpText(lang) {
  if (lang === 'pl') {
    return [
      'supadrift — porównuje migracje SQL na dysku z rzeczywistym stanem bazy Supabase',
      '',
      'UŻYCIE',
      '  supadrift [opcje]',
      '  supadrift init [--dry-run] [--force]',
      '',
      'POŁĄCZENIE (szczegóły w README, sekcja „Połączenie”)',
      '  Adres bazy WYŁĄCZNIE ze zmiennej środowiskowej albo z .env:',
      '    SUPADRIFT_DB_URL   (albo SUPABASE_DB_URL, albo DATABASE_URL)',
      '  Argument z adresem albo kluczem jest ODRZUCANY — argumenty trafiają',
      '  do historii powłoki i do logów.',
      '',
      '  Albo bez żadnego hasła, jeśli masz zalinkowany projekt w Supabase CLI:',
      '    supadrift --via-cli',
      '',
      'JĘZYK',
      '  --lang en               angielski (domyślnie)',
      '  --lang pl               polski; bez --lang także LANG=pl*',
      '',
      'OPCJE',
      '  --migrations <katalog>  katalog z migracjami (domyślnie ./supabase/migrations)',
      '  --via-cli               czytaj bazę przez `supabase db query --linked`',
      '  --workdir <katalog>     katalog projektu Supabase dla --via-cli',
      '  --schema <nazwa>        schemat do sprawdzenia, można powtórzyć (domyślnie public)',
      '  --as-of <prefiks>       pomiń migracje późniejsze niż podany prefiks nazwy',
      '  --only <fragment>       tylko funkcje, których nazwa zawiera fragment',
      '  --ignore-role <rola>    pomijaj tę rolę przy porównaniu, można powtórzyć',
      '  --no-intent             pomiń kontrolę zamiaru (funkcje bez wołającego)',
      '  --no-tables             pomiń sprawdzenie tabel (RLS i FORCE)',
      '  --no-policies           pomiń sprawdzenie polityk',
      '  --no-secdef             pomiń kontrolę search_path w SECURITY DEFINER',
      '  --no-grants             pomiń nadania na tabelach i kolumnach',
      '  --no-triggers           pomiń wyzwalacze tabelowe i zdarzeniowe',
      '  --allow-manual <nazwa>  ten wyzwalacz jest zakładany ręcznie, poza migracjami;',
      '                          będzie wypisywany osobno i nie wpłynie na kod wyjścia',
      '  --no-policy-expr        porównuj polityki bez treści wyrażeń USING/WITH CHECK',
      '  --allow-owner-only <f>  ta funkcja MA być dostępna tylko dla właściciela,',
      '                          można powtórzyć; przyjmuje nazwę albo pełny podpis',
      '  --allow-search-path <f> ta funkcja SECURITY DEFINER MA taki search_path,',
      '                          jaki ma; można powtórzyć',
      '  --allow-no-policy <t>   ta tabela MA mieć RLS bez polityk (tylko service_role),',
      '                          można powtórzyć',
      '                          Te trzy listy nie chowają pozycji: co zdjęły, jest',
      '                          policzone w „wyjaśnione” i wypisane z nazwy.',
      '  --sarif <plik>          zapisz wynik jako SARIF 2.1.0 (podzbiór dla GitHub',
      '                          code scanning). Z tą opcją kod wyjścia to 0 nawet',
      '                          przy zgłoszeniach — wyniki idą do zakładki Security,',
      '                          a nie do wyniku budowania. Błąd krytyczny nadal daje 2.',
      '  --sarif-base <katalog>  korzeń repozytorium dla ścieżek w SARIF',
      '                          (domyślnie katalog bieżący)',
      '  --hide-target           nie pokazuj hosta ani identyfikatora projektu',
      '                          (do logów, które zobaczy ktoś postronny)',
      '  --config <plik>         plik z listami wyjątków (domyślnie supadrift.json',
      '                          w bieżącym katalogu albo w katalogu projektu Supabase)',
      '  --fix <plik>            zapisz migrację naprawczą do pliku',
      '  --no-fix                nie wypisuj migracji naprawczej na ekran',
      '  --rls [katalog]         audyt offline RLS i SECURITY DEFINER w plikach SQL (bez bazy)',
      '  --format <text|json|sarif|github>  format wyjścia na stdout (domyślnie text)',
      '  --mcp                   uruchom serwer MCP na stdio (także: supadrift mcp)',
      '  --json                  wynik jako JSON',
      '  --quiet, -q             pomiń zbędny tekst na stdout; kody wyjścia i formaty maszynowe zostają',
      '  --debug                 wypisz stos wywołań przy błędzie wewnętrznym (także DEBUG=1)',
      '  --env-file <plik>       skąd czytać .env (domyślnie ./.env)',
      '  --lang <en|pl>          język pomocy, komunikatów CLI i raportu',
      '  -h, --help              ta pomoc',
      '  -v, --version           wypisz wersję i zakończ',
      '',
      'KOD WYJŚCIA',
      '  0  czysto        1  znaleziono rozjazd        2  błąd',
      '',
      'supadrift czyta bazę i nic więcej. Nie tworzy, nie zmienia, nie nadaje,',
      'nie usuwa. Migracji naprawczej NIE STOSUJE — wypisuje ją do wklejenia.',
    ].join('\n');
  }

  return [
    'supadrift — compares SQL migrations on disk with the live state of a Supabase database',
    '',
    'USAGE',
    '  supadrift [options]',
    '  supadrift init [--dry-run] [--force]',
    '',
    'CONNECTION (details in the README, "Connecting")',
    '  The database address comes ONLY from an environment variable or from .env:',
    '    SUPADRIFT_DB_URL   (or SUPABASE_DB_URL, or DATABASE_URL)',
    '  An argument that holds an address or a key is REFUSED — arguments end up',
    '  in shell history and in logs.',
    '',
    '  Or with no password at all, if the project is linked in the Supabase CLI:',
    '    supadrift --via-cli',
    '',
    'LANGUAGE',
    '  --lang en               English (default)',
    '  --lang pl               Polish; without --lang, LANG=pl* also selects Polish',
    '',
    'OPTIONS',
    '  --migrations <dir>      migrations directory (default ./supabase/migrations)',
    '  --via-cli               read the database through `supabase db query --linked`',
    '  --workdir <dir>         Supabase project directory for --via-cli',
    '  --schema <name>         schema to check, repeatable (default public)',
    '  --as-of <prefix>        ignore migrations later than the given filename prefix',
    '  --only <fragment>       only functions whose name contains the fragment',
    '  --ignore-role <role>    skip this role when comparing, repeatable',
    '  --no-intent             skip the intent check (functions with no caller)',
    '  --no-tables             skip table checks (RLS and FORCE)',
    '  --no-policies           skip policy checks',
    '  --no-secdef             skip the SECURITY DEFINER search_path check',
    '  --no-grants             skip table and column grants',
    '  --no-triggers           skip table and event triggers',
    '  --allow-manual <name>   this trigger is created by hand, outside migrations;',
    '                          it is listed separately and does not affect the exit code',
    '  --no-policy-expr        compare policies without USING/WITH CHECK bodies',
    '  --allow-owner-only <f>  this function IS meant to be owner-only, repeatable;',
    '                          accepts a name or a full signature',
    '  --allow-search-path <f> this SECURITY DEFINER function IS meant to have the',
    '                          search_path it has, repeatable',
    '  --allow-no-policy <t>   this table IS meant to have RLS with no policies',
    '                          (service_role only), repeatable',
    '                          These three lists do not hide items: what they set',
    '                          aside is counted under "explained" and named.',
    '  --sarif <file>          write the result as SARIF 2.1.0 (subset for GitHub',
    '                          code scanning). With this option the exit code is 0',
    '                          even when there are findings — results go to the',
    '                          Security tab, not the build result. A fatal error still exits 2.',
    '  --sarif-base <dir>      repository root for paths inside the SARIF file',
    '                          (default: current directory)',
    '  --hide-target           do not show the host or the project reference',
    '                          (for logs a stranger will read)',
    '  --config <file>         exception lists (default supadrift.json in the',
    '                          current directory or in the Supabase project directory)',
    '  --fix <file>            write the repair migration to a file',
    '  --no-fix                do not print the repair migration',
    '  --rls [dir]             offline RLS & SECURITY DEFINER SQL audit (no DB required)',
    '  --format <text|json|sarif|github>  stdout output format (default: text)',
    '  --mcp                   start MCP stdio server (alias: supadrift mcp)',
    '  --json                  output as JSON',
    '  --quiet, -q             suppress non-essential stdout; exit codes and machine formats stay',
    '  --debug                 print a stack trace on an internal error (also DEBUG=1)',
    '  --env-file <file>       where to read .env from (default ./.env)',
    '  --lang <en|pl>          language of help, CLI messages, and the report',
    '  -h, --help              this help',
    '  -v, --version           print the version and exit',
    '',
    'EXIT CODES',
    '  0  clean        1  drift found        2  error',
    '',
    'supadrift reads the database and nothing else. It does not create, alter,',
    'grant, or drop. It does NOT apply the repair migration — it prints it to paste.',
  ].join('\n');
}

module.exports = { detectLang, invalidLang, langFromArgv, readLangFlag, t, helpText, messages: S };
