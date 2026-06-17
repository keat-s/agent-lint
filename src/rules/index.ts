import type { Rule } from '../types.js';
import { al001 } from './AL001-wildcard-scope.js';
import { al002 } from './AL002-auto-approve-high-impact.js';
import { al003 } from './AL003-instruction-in-description.js';
import { al004 } from './AL004-destructive-no-hitl.js';
import { al005 } from './AL005-unbounded-resource.js';
import { al006 } from './AL006-mutable-server-pin.js';
import { al007 } from './AL007-remote-input-to-shell.js';
import { al008 } from './AL008-network-exposed-no-origin.js';
import { al009 } from './AL009-credential-in-tool.js';
import { al010 } from './AL010-exfiltration-composite.js';
import { al011 } from './AL011-no-credential-expiry.js';

/**
 * The rule registry. Adding a rule = writing one module exporting a `Rule`
 * and appending it here; the engine, reporters, config, and `list-rules`
 * pick it up automatically.
 */
export const rules: Rule[] = [al001, al002, al003, al004, al005, al006, al007, al008, al009, al010, al011];
