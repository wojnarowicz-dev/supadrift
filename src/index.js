'use strict';

// Library entry point. The command line lives in bin/supadrift.mjs.

module.exports = {
  ...require('./tokenizer'),
  ...require('./signature'),
  ...require('./expected'),
  ...require('./introspect'),
  ...require('./compare'),
  ...require('./report'),
  ...require('./rls-audit'),
  mcp: require('./mcp'),
  secrets: require('./secrets'),
  readonly: require('./db/readonly'),
  drivers: {
    pg: require('./db/pg'),
    cli: require('./db/cli'),
  },
};
