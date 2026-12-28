# Contributing

A false alarm or a missed case is the most useful thing you can send. A few lines
of code that show it are enough; you do not need a fix.

## Report something

Open an issue with the matching form. Cut the example down to something you
wrote for the report. Do not paste private code, keys or connection strings:
issues here are public.

## Change something

```bash
git clone https://github.com/wojnarowicz-dev/supadrift.git
cd supadrift
npm ci
npm test
```

Node 18 or newer. CI runs the same command on Node 18, 20 and 22, on Ubuntu and
Windows.

`npm run gate` runs the commands in the README and compares them with what the tool prints. Unset `SUPADRIFT_DB_URL` first, or the gate will try to use it. The tests need no database.

## Verifying your change

Reproduce CI locally with `npm ci && npm test && npm run gate`.

1. Write the test first and run it on the old code. It has to fail there.
2. Change the code until it passes, and run the whole suite.
3. Keep one subject per pull request, on its own branch, and say in it what was
   wrong and how you checked.

A change that silences a false alarm also needs a test showing that a real case
next to it is still reported.

## Before a larger change

Open an issue first. A new rule or language is worth discussing before you spend
an evening on it.

By contributing you agree that your work is released under the [MIT license](LICENSE).
