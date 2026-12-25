// SPDX-License-Identifier: Apache-2.0
// rpcd/ucode backend for luci-app-freeradius3

'use strict';

import { cursor } from 'uci';
import {
	access, chmod, glob, mkdir, popen, readfile, rename, rmdir, stat, unlink, writefile
} from 'fs';

const CONFIG = 'freeradius3';
const UCI_FILE = '/etc/config/freeradius3';
const RADDB = '/etc/freeradius3';
const LUCI_DIR = RADDB + '/luci';
const BACKUP_DIR = LUCI_DIR + '/backup';
const LAST_GOOD_DIR = BACKUP_DIR + '/last-good';
const FAILED_DIR = BACKUP_DIR + '/failed';
const LAST_GOOD_UCI = LAST_GOOD_DIR + '/freeradius3.config';
const FAILED_UCI = FAILED_DIR + '/freeradius3.config';
const ORIG_RADIUSD_DEFAULT = BACKUP_DIR + '/radiusd.default.orig';
const CLIENTS_FILE = RADDB + '/clients.conf';
const AUTHORIZE_FILE = RADDB + '/mods-config/files/authorize';
const CLIENTS_FRAGMENT = LUCI_DIR + '/clients.conf';
const USERS_FRAGMENT = LUCI_DIR + '/users';
const RADIUSD_DEFAULT = '/etc/default/radiusd';
const RADIUSD = '/usr/sbin/radiusd';
const INIT = '/etc/init.d/radiusd';
const INCLUDE_CLIENTS = '$INCLUDE /etc/freeradius3/luci/clients.conf';
const INCLUDE_USERS = '$INCLUDE /etc/freeradius3/luci/users';
const MARKER = '# Managed by luci-app-freeradius3';
const GENERATED_HEADER = MARKER + '. Do not edit; changes are overwritten on apply.\n';
const CHECK_OUTPUT_LIMIT = 8192;
const ACTION_OUTPUT_LIMIT = 4096;
const OPENSSL = '/usr/bin/openssl';
const EAP_CONFIG = RADDB + '/mods-enabled/eap';
const CERTS_DIR = RADDB + '/certs';
const CA_FILE = CERTS_DIR + '/ca.pem';
const SERVER_FILE = CERTS_DIR + '/server.pem';
const CERTS_BACKUP_DIR = BACKUP_DIR + '/certs';
const CERT_MARKER = LUCI_DIR + '/certs.managed';
const MAX_PEM_SIZE = 65536;
const MAX_KEY_PASSWORD_LENGTH = 256;
const RADIUSD_CONF = RADDB + '/radiusd.conf';
const DEFAULT_LOG_PATH = '/var/log/radius.log';
const LOG_TAIL_LINES = 200;
const LOG_OUTPUT_LIMIT = 65536;
const DEFAULT_RADACCT_DIR = '/var/db/radacct';
const DEFAULT_ACCT_STATE_DIR = '/etc/freeradius3/accounting';
const ACCT_STATE_FILE = 'accounting.json';
const JOURNAL_FILE = 'accounting.log';
const JOURNAL_MAX_BYTES = 512 * 1024;
const DEFAULT_HISTORY_DAYS = 30;
const MAX_DETAIL_READ = 512 * 1024;
const DETAIL_STATE_VERSION = 2;

const SERVER_PATH_VALUES = [
	'/etc/freeradius3/certs/server.pem',
	'${certdir}/server.pem',
	'${confdir}/certs/server.pem',
	'${raddbdir}/certs/server.pem'
];

const CA_PATH_VALUES = [
	'/etc/freeradius3/certs/ca.pem',
	'${certdir}/ca.pem',
	'${cadir}/ca.pem',
	'${confdir}/certs/ca.pem',
	'${raddbdir}/certs/ca.pem'
];

const CLIENT_NAME_RE = /^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$/;
const USERNAME_RE = /^[A-Za-z0-9][A-Za-z0-9_.@+-]{0,63}$/;
const CONTROL_CHAR_RE = /[[:cntrl:]]/;
const UINT_RE = /^[0-9]+$/;
const ACTION_RE = /^(start|stop|restart|enable|disable)$/;
const IPV4_RE = /^([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})(\/([0-9]{1,2}))?$/;
const IPV6_RE = /^([0-9A-Fa-f:.]+)(\/([0-9]{1,3}))?$/;

function to_string(value) {
	if (value == null)
		return '';

	if (type(value) == 'string')
		return value;

	return sprintf('%s', value);
}

function to_uint(value) {
	value = trim(to_string(value));

	if (match(value, UINT_RE) == null)
		return 0;

	return int(value);
}

function error_message(e) {
	let msg = null;

	try {
		msg = e?.message;
	}
	catch (x) {
		msg = null;
	}

	return msg ?? to_string(e);
}

function failure(e) {
	return { ok: false, error: error_message(e) };
}

function clip_output(text, limit) {
	text = text ?? '';

	if (length(text) <= limit)
		return { text, truncated: false };

	return { text: substr(text, length(text) - limit), truncated: true };
}

function run_cmd(command) {
	const proc = popen(command, 'r');

	if (!proc)
		return { rc: -1, output: '' };

	let output = '';

	try {
		output = proc.read('all') ?? '';
	}
	catch (e) {
		output = '';
	}

	const rc = proc.close();

	return { rc: rc ?? -1, output };
}

function is_enabled(value) {
	if (type(value) == 'boolean')
		return value;

	if (value == null || value == '')
		return true;

	return value == '1';
}

function as_list(value) {
	if (value == null)
		return [];

	if (type(value) == 'array')
		return value;

	return [value];
}

function valid_text(value, max_length) {
	if (value == null)
		return true;

	if (type(value) != 'string')
		value = to_string(value);

	return length(value) <= max_length && match(value, CONTROL_CHAR_RE) == null;
}

function is_uint(value, min, max) {
	if (type(value) != 'string')
		value = to_string(value);

	if (match(value, UINT_RE) == null)
		return false;

	const n = int(value);

	return n >= min && n <= max;
}

function valid_ip(value, allow_cidr) {
	if (type(value) != 'string')
		value = to_string(value);

	const s = trim(value);

	if (s == '')
		return false;

	let m = match(s, IPV4_RE);

	if (m) {
		for (let i = 1; i <= 4; i++)
			if (int(m[i]) > 255)
				return false;

		if (m[6] != null && int(m[6]) > 32)
			return false;

		if (!allow_cidr && m[5] != null)
			return false;

		return true;
	}

	m = match(s, IPV6_RE);

	if (m && index(m[1], ':') >= 0) {
		if (m[3] != null && int(m[3]) > 128)
			return false;

		if (!allow_cidr && m[2] != null)
			return false;

		return true;
	}

	return false;
}

function shellquote(value) {
	value = to_string(value);

	return "'" + replace(value, "'", "'\\''") + "'";
}

function config_quote(value) {
	value = to_string(value);
	value = replace(value, "\\", "\\\\");
	value = replace(value, "\"", "\\\"");

	return value;
}

function password_quote(value) {
	value = to_string(value);
	value = replace(value, "%", "%%");
	value = replace(value, "\\", "\\\\");
	value = replace(value, "\"", "\\\"");

	return value;
}

function read_model(uc) {
	const main = uc.get_all(CONFIG, 'main') ?? {};
	const clients = [];
	const users = [];

	uc.foreach(CONFIG, 'client', (s) => {
		push(clients, {
			name: trim(s.name ?? ''),
			ipaddr: trim(s.ipaddr ?? ''),
			secret: s.secret ?? '',
			enabled: is_enabled(s.enabled)
		});
	});

	uc.foreach(CONFIG, 'user', (s) => {
		push(users, {
			username: trim(s.username ?? ''),
			password: s.password ?? '',
			enabled: is_enabled(s.enabled),
			vlan: trim(s.vlan ?? ''),
			session_timeout: trim(s.session_timeout ?? ''),
			simultaneous_use: trim(s.simultaneous_use ?? ''),
			attributes: as_list(s.attributes)
		});
	});

	return {
		main: {
			ipaddr: trim(main.ipaddr ?? ''),
			options: main.options ?? '',
			state_dir: trim(main.state_dir ?? ''),
			delete_detail: (main.delete_detail == '1' || main.delete_detail == true),
			history_days: trim(main.history_days ?? '')
		},
		clients,
		users
	};
}

function validate_model(model) {
	const errors = [];
	const seen_client = {};
	const seen_ip = {};
	const seen_user = {};

	if (model.main.ipaddr != '' && !valid_ip(model.main.ipaddr, false))
		push(errors, `Invalid listen address: ${model.main.ipaddr}`);

	if (!valid_text(model.main.options, 512) || match(to_string(model.main.options ?? ''), /[;|&`$<>]/))
		push(errors, 'Additional startup options are too long or contain invalid characters');

	const state_dir = trim(model.main.state_dir ?? '');

	if (state_dir != '' && (substr(state_dir, 0, 1) != '/' || !valid_text(state_dir, 256) || index(state_dir, '..') >= 0 || match(state_dir, /^\/(etc\/freeradius3|var|mnt|opt)(\/|$)/) == null))
		push(errors, 'Accounting state directory must be an absolute path under /etc/freeradius3, /var, /mnt, or /opt without ".."');

	const history_days = trim(to_string(model.main.history_days ?? ''));

	if (history_days != '' && (match(history_days, /^[0-9]+$/) == null || to_uint(history_days) > 3650))
		push(errors, 'History retention days must be an integer between 0 and 3650 (0 disables pruning)');

	for (let c in model.clients) {
		if (!c.enabled)
			continue;

		const label = c.name != '' ? c.name : '(unnamed)';
		const client_key = 'c:' + c.name;

		if (match(c.name, CLIENT_NAME_RE) == null) {
			push(errors, `Client ${label}: name must be 1-64 characters (letters, digits, dot, underscore, hyphen)`);
		}
		else if (lc(c.name) == 'localhost' || lc(c.name) == 'localhost_ipv6') {
			push(errors, `Client ${label}: conflicts with built-in client name`);
		}
		else if (seen_client[client_key]) {
			push(errors, `Client ${label}: duplicate name`);
		}
		else {
			seen_client[client_key] = true;
		}

		if (!valid_ip(c.ipaddr, true)) {
			push(errors, `Client ${label}: invalid IP address or CIDR`);
		}
		else if (c.ipaddr == '127.0.0.1' || c.ipaddr == '::1') {
			push(errors, `Client ${label}: ${c.ipaddr} is reserved by the built-in localhost client`);
		}
		else if (seen_ip['i:' + c.ipaddr]) {
			push(errors, `Client ${label}: duplicate IP address or subnet`);
		}
		else {
			seen_ip['i:' + c.ipaddr] = true;
		}

		if (length(to_string(c.secret)) == 0 || !valid_text(c.secret, 128))
			push(errors, `Client ${label}: shared secret must be 1-128 printable characters`);
	}

	for (let u in model.users) {
		if (!u.enabled)
			continue;

		const label = u.username != '' ? u.username : '(unnamed)';
		const user_key = 'u:' + u.username;

		if (match(u.username, USERNAME_RE) == null) {
			push(errors, `User ${label}: username must be 1-64 characters (letters, digits, ., _, @, +, -)`);
		}
		else if (lc(u.username) == 'default') {
			push(errors, `User ${label}: DEFAULT is a reserved FreeRADIUS keyword`);
		}
		else if (seen_user[user_key]) {
			push(errors, `User ${label}: duplicate username`);
		}
		else {
			seen_user[user_key] = true;
		}

		if (length(to_string(u.password)) == 0 || !valid_text(u.password, 128))
			push(errors, `User ${label}: password must be 1-128 printable characters`);

		if (u.vlan != '' && !is_uint(u.vlan, 1, 4094))
			push(errors, `User ${label}: VLAN must be an integer between 1 and 4094`);

		if (u.session_timeout != '' && !is_uint(u.session_timeout, 1, 2147483647))
			push(errors, `User ${label}: Session-Timeout must be a positive integer (seconds)`);

		if (u.simultaneous_use != '' && !is_uint(u.simultaneous_use, 1, 2147483647))
			push(errors, `User ${label}: Simultaneous-Use must be a positive integer`);

		for (let a in u.attributes) {
			const item = to_string(a);

			if (trim(item) == '')
				continue;

			if (!valid_text(item, 512))
				push(errors, `User ${label}: reply attribute "${item}" is too long or contains control characters`);
		}
	}

	return errors;
}

function render_clients(clients) {
	let out = GENERATED_HEADER;

	for (let c in clients) {
		if (!c.enabled)
			continue;

		out += `\nclient ${c.name} {\n\tipaddr = ${c.ipaddr}\n\tsecret = "${config_quote(c.secret)}"\n}\n`;
	}

	return out;
}

function render_users(users) {
	let out = GENERATED_HEADER;

	for (let u in users) {
		if (!u.enabled)
			continue;

		let check = `${u.username} Cleartext-Password := "${password_quote(u.password)}"`;

		if (u.simultaneous_use != '')
			check += `, Simultaneous-Use := ${u.simultaneous_use}`;

		const reply = [];

		if (u.session_timeout != '')
			push(reply, `Session-Timeout = ${u.session_timeout}`);

		if (u.vlan != '') {
			push(reply, 'Tunnel-Type = VLAN');
			push(reply, 'Tunnel-Medium-Type = IEEE-802');
			push(reply, `Tunnel-Private-Group-Id = "${u.vlan}"`);
		}

		for (let a in u.attributes) {
			let item = trim(to_string(a));

			while (length(item) > 0 && substr(item, length(item) - 1) == ',')
				item = trim(substr(item, 0, length(item) - 1));

			if (item != '')
				push(reply, item);
		}

		out += `\n${check}\n`;

		if (length(reply) > 0)
			out += `\t${join(",\n\t", reply)}\n`;
	}

	return out;
}

function render_radiusd_default(main) {
	return `${MARKER}\nIPADDR=${shellquote(main.ipaddr)}\nOPTIONS=${shellquote(main.options)}\n`;
}

function contains_line(content, line) {
	for (let l in split(content ?? '', '\n'))
		if (trim(l) == line)
			return true;

	return false;
}

function ensure_include(content, line) {
	content = content ?? '';

	if (contains_line(content, line))
		return content;

	return `${MARKER}\n${line}\n${content}`;
}

function ensure_dir(path) {
	if (path == '' || access(path))
		return true;

	const parts = split(path, '/');
	let current = '';

	for (let part in parts) {
		if (part == '')
			continue;

		current += '/' + part;

		if (!access(current) && mkdir(current, 0o755) == null)
			return false;
	}

	return access(path) == true;
}

function write_file(path, content, mode) {
	const tmp = path + '.luci-tmp';

	unlink(tmp);

	if (writefile(tmp, content) == null)
		return false;

	if (mode != null && !chmod(tmp, mode)) {
		unlink(tmp);
		return false;
	}

	if (!rename(tmp, path)) {
		unlink(tmp);
		return false;
	}

	return true;
}

function write_file_inplace(path, content) {
	return writefile(path, content) != null;
}

function snapshot_file(path, mode, inplace) {
	const content = readfile(path);

	return {
		path,
		exists: content != null,
		content: content ?? '',
		mode: mode ?? null,
		inplace: inplace == true
	};
}

function restore_file(snap) {
	if (!snap.exists) {
		unlink(snap.path);
		return;
	}

	if (snap.inplace) {
		if (!write_file_inplace(snap.path, snap.content))
			die(`Failed to restore: ${snap.path}`);
	}
	else if (!write_file(snap.path, snap.content, snap.mode)) {
		die(`Failed to restore: ${snap.path}`);
	}
}

function store_failed_uci(attempted) {
	if (attempted == null)
		return;

	try {
		if (!ensure_dir(FAILED_DIR))
			return;

		write_file(FAILED_UCI, attempted, 0o600);
	}
	catch (e) {
		// Failure to save diagnostic copy must not abort rollback
	}
}

function ubus_service_status() {
	const r = run_cmd("ubus call service list '{\"name\":\"radiusd\"}' 2>/dev/null");
	const result = { running: false, pids: [], instances: [] };

	if (r.rc != 0 || trim(r.output) == '')
		return result;

	let data = null;

	try {
		data = json(r.output);
	}
	catch (e) {
		data = null;
	}

	const svc = data?.radiusd;

	if (!svc?.instances)
		return result;

	for (let name, inst in svc.instances) {
		const up = !!inst?.running;

		if (up) {
			result.running = true;

			if (inst.pid)
				push(result.pids, inst.pid);
		}

		push(result.instances, {
			name,
			running: up,
			pid: inst?.pid ?? null
		});
	}

	return result;
}

function service_running() {
	return ubus_service_status().running;
}

function service_enabled() {
	return length(glob('/etc/rc.d/[SK][0-9][0-9]radiusd')) > 0;
}

function wait_for_service(want_running, attempts) {
	for (let i = 0; i < attempts; i++) {
		if (service_running() == want_running)
			return true;

		run_cmd('sleep 1');
	}

	return service_running() == want_running;
}

function run_init(action) {
	return run_cmd(`${INIT} ${action} 2>&1`);
}

function restart_service_checked() {
	const r = run_init('restart');
	const up = wait_for_service(true, 10);

	return {
		ok: r.rc == 0 && up,
		rc: r.rc,
		running: up,
		output: r.output
	};
}

function run_config_check() {
	if (!access(RADIUSD))
		return { rc: -1, output: '/usr/sbin/radiusd not found\n' };

	return run_cmd(`${RADIUSD} -XC 2>&1`);
}

function config_check() {
	const r = run_config_check();
	const out = clip_output(r.output, CHECK_OUTPUT_LIMIT);

	return {
		ok: r.rc == 0,
		rc: r.rc,
		output: out.text,
		truncated: out.truncated
	};
}

function rollback_apply(snaps, was_running, last_good, attempted_uci, service_touched) {
	const errors = [];

	store_failed_uci(attempted_uci);

	for (let i = length(snaps) - 1; i >= 0; i--) {
		try {
			restore_file(snaps[i]);
		}
		catch (e) {
			push(errors, error_message(e));
		}
	}

	if (last_good != null) {
		try {
			if (!write_file(UCI_FILE, last_good, 0o600))
				push(errors, 'Failed to restore UCI configuration');
		}
		catch (e) {
			push(errors, 'Failed to restore UCI configuration: ' + error_message(e));
		}
	}

	if (service_touched && was_running) {
		try {
			run_init('restart');

			if (!wait_for_service(true, 10))
				push(errors, 'Previous configuration restored, but service failed to restart');
		}
		catch (e) {
			push(errors, 'Failed to restore previous service state: ' + error_message(e));
		}
	}

	return errors;
}

function apply_config() {
	if (!access(RADIUSD))
		return failure('/usr/sbin/radiusd not found; install freeradius3-default first');

	if (!access(INIT))
		return failure('/etc/init.d/radiusd not found; install freeradius3 first');

	if (!access(CLIENTS_FILE))
		return failure('/etc/freeradius3/clients.conf not found; install freeradius3 first');

	if (!access(AUTHORIZE_FILE))
		return failure('/etc/freeradius3/mods-config/files/authorize not found; install freeradius3-mod-files');

	const uc = cursor();

	if (!uc.load(CONFIG))
		return failure(`Unable to read /etc/config/${CONFIG}`);

	const model = read_model(uc);
	const errors = validate_model(model);

	if (length(errors) > 0)
		return { ok: false, error: 'Configuration validation failed', errors };

	if (!uc.commit(CONFIG))
		return failure('Failed to save UCI configuration');

	const was_running = service_running();
	const attempted_uci = readfile(UCI_FILE);
	const last_good = readfile(LAST_GOOD_UCI);

	const snaps = [
		snapshot_file(CLIENTS_FRAGMENT, 0o600, false),
		snapshot_file(USERS_FRAGMENT, 0o600, false),
		snapshot_file(RADIUSD_DEFAULT, 0o600, false),
		snapshot_file(CLIENTS_FILE, null, true),
		snapshot_file(AUTHORIZE_FILE, null, true),
		snapshot_file(LAST_GOOD_UCI, 0o600, false)
	];

	let service_touched = false;

	try {
		if (!ensure_dir(LUCI_DIR) || !ensure_dir(BACKUP_DIR) ||
		    !ensure_dir(LAST_GOOD_DIR) || !ensure_dir(FAILED_DIR))
			die('Unable to create directory /etc/freeradius3/luci');

		if (!ensure_dir('/etc/default'))
			die('Unable to create directory /etc/default');

		const pre_default = snaps[2].content;

		if (snaps[2].exists &&
		    match(pre_default, /Managed by luci-app-freeradius3/) == null &&
		    !access(ORIG_RADIUSD_DEFAULT)) {
			if (!write_file(ORIG_RADIUSD_DEFAULT, pre_default, 0o600))
				die('Failed to back up original /etc/default/radiusd');
		}

		const clients_fragment = render_clients(model.clients);
		const users_fragment = render_users(model.users);
		const radiusd_default = render_radiusd_default(model.main);
		const clients_conf = ensure_include(snaps[3].content, INCLUDE_CLIENTS);
		const authorize = ensure_include(snaps[4].content, INCLUDE_USERS);

		if (!write_file(CLIENTS_FRAGMENT, clients_fragment, 0o600))
			die('Failed to write clients configuration');

		if (!write_file(USERS_FRAGMENT, users_fragment, 0o600))
			die('Failed to write users configuration');

		if (!write_file_inplace(CLIENTS_FILE, clients_conf))
			die('Failed to update clients.conf');

		if (!write_file_inplace(AUTHORIZE_FILE, authorize))
			die('Failed to update authorize file');

		if (!write_file(RADIUSD_DEFAULT, radiusd_default, 0o600))
			die('Failed to write /etc/default/radiusd');

		chmod(UCI_FILE, 0o600);
		chmod(LUCI_DIR, 0o700);
		chmod(BACKUP_DIR, 0o700);
		chmod(LAST_GOOD_DIR, 0o700);
		chmod(FAILED_DIR, 0o700);

		const chk = run_config_check();
		const chk_out = clip_output(chk.output, CHECK_OUTPUT_LIMIT);

		if (chk.rc != 0) {
			const rb_errors = rollback_apply(snaps, was_running, last_good, attempted_uci, false);

			return {
				ok: false,
				error: 'FreeRADIUS configuration check failed',
				rc: chk.rc,
				check_output: chk_out.text,
				check_truncated: chk_out.truncated,
				rolled_back: length(rb_errors) == 0,
				uci_rolled_back: last_good != null,
				rollback_errors: rb_errors,
				restarted: false,
				running: service_running()
			};
		}

		if (was_running) {
			service_touched = true;

			const rs = restart_service_checked();

			if (!rs.ok) {
				const rs_out = clip_output(rs.output, ACTION_OUTPUT_LIMIT);
				const rb_errors = rollback_apply(snaps, was_running, last_good, attempted_uci, service_touched);

				return {
					ok: false,
					error: 'Configuration passed check but service restart failed; rolled back',
					rc: rs.rc,
					check_output: chk_out.text,
					check_truncated: chk_out.truncated,
					service_output: rs_out.text,
					service_output_truncated: rs_out.truncated,
					rolled_back: length(rb_errors) == 0,
					uci_rolled_back: last_good != null,
					rollback_errors: rb_errors,
					restarted: false,
					running: service_running()
				};
			}
		}

		if (attempted_uci == null)
			die('Unable to read /etc/config/freeradius3');

		if (!write_file(LAST_GOOD_UCI, attempted_uci, 0o600))
			die('Failed to save last-good configuration snapshot');

		return {
			ok: true,
			applied: true,
			restarted: was_running,
			running: service_running(),
			enabled: service_enabled(),
			check_output: chk_out.text,
			check_truncated: chk_out.truncated
		};
	}
	catch (e) {
		const rb_errors = rollback_apply(snaps, was_running, last_good, attempted_uci, service_touched);

		return {
			ok: false,
			error: 'Failed to apply configuration: ' + error_message(e),
			rolled_back: length(rb_errors) == 0,
			uci_rolled_back: last_good != null,
			rollback_errors: rb_errors,
			restarted: false,
			running: service_running()
		};
	}
}

function get_status() {
	const svc = ubus_service_status();
	let main = {};

	try {
		const uc = cursor();

		uc.load(CONFIG);
		main = uc.get_all(CONFIG, 'main') ?? {};
	}
	catch (e) {
		main = {};
	}

	return {
		ok: true,
		running: svc.running,
		pids: svc.pids,
		instances: svc.instances,
		enabled: service_enabled(),
		installed: access(RADIUSD) && access(INIT) ? true : false,
		ipaddr: trim(main.ipaddr ?? ''),
		options: main.options ?? '',
		last_good: access(LAST_GOOD_UCI) ? true : false,
		failed_snapshot: access(FAILED_UCI) ? true : false
	};
}

function service_action(action) {
	if (type(action) != 'string' || match(action, ACTION_RE) == null)
		return failure('Unsupported service action');

	const r = run_init(action);
	const out = clip_output(r.output, ACTION_OUTPUT_LIMIT);
	let ok = r.rc == 0;
	let running = service_running();
	let error = null;

	if (action == 'start' || action == 'restart') {
		const up = wait_for_service(true, 10);

		running = up;
		ok = ok && up;
		error = action == 'start' ? 'Failed to start service' : 'Failed to restart service';
	}
	else if (action == 'stop') {
		const down = wait_for_service(false, 5);

		running = service_running();
		ok = ok && down;
		error = 'Failed to stop service';
	}
	else {
		error = action == 'enable' ? 'Failed to enable service at boot' : 'Failed to disable service at boot';
	}

	return {
		ok,
		rc: r.rc,
		action,
		running,
		enabled: service_enabled(),
		output: out.text,
		truncated: out.truncated,
		error: ok ? null : error
	};
}

// --- Certificate management ---

function in_list(values, needle) {
	for (let value in values)
		if (value == needle)
			return true;

	return false;
}

function cert_command_failed(message, output) {
	const out = clip_output(output ?? '', 1024);
	const detail = trim(out.text);

	die((detail == '') ? message : `${message}\n${detail}`);
}

function parse_config_scalar(raw) {
	raw = trim(raw ?? '');

	if (raw == '')
		return '';

	const quote = substr(raw, 0, 1);

	if (quote == '"' || quote == "'") {
		let out = '';
		let i = 1;
		let closed = false;

		while (i < length(raw)) {
			const ch = substr(raw, i, 1);

			if (ch == '\\') {
				i++;

				if (i >= length(raw))
					die('Incomplete escape sequence in configuration value');

				out += substr(raw, i, 1);
				i++;
			}
			else if (ch == quote) {
				closed = true;
				break;
			}
			else {
				out += ch;
				i++;
			}
		}

		if (!closed)
			die('Unterminated quote in configuration value');

		return out;
	}

	const hash = index(raw, '#');

	if (hash >= 0)
		raw = trim(substr(raw, 0, hash));

	if (match(raw, /[[:space:]]/))
		die('Unquoted configuration value contains whitespace');

	return raw;
}

function read_active_assignments(content, keys) {
	const found = {};
	let lineno = 0;

	for (let key in keys)
		found[key] = [];

	for (let line in split(content ?? '', '\n')) {
		lineno++;

		const s = trim(line);

		if (s == '' || substr(s, 0, 1) == '#')
			continue;

		const eq = index(s, '=');

		if (eq <= 0)
			continue;

		const key = trim(substr(s, 0, eq));

		if (!in_list(keys, key))
			continue;

		push(found[key], {
			line: lineno,
			raw: trim(substr(s, eq + 1))
		});
	}

	return found;
}

function read_eap_assignments(content) {
	return read_active_assignments(content, [
		'private_key_password',
		'certificate_file',
		'private_key_file',
		'ca_file'
	]);
}

function eap_cert_config() {
	const content = readfile(EAP_CONFIG);

	if (content == null)
		die('/etc/freeradius3/mods-enabled/eap not found; install freeradius3-mod-eap first');

	const found = read_eap_assignments(content);

	if (length(found.certificate_file) != 1)
		die('Unexpected certificate_file configuration in mods-enabled/eap (expected exactly one entry)');

	if (length(found.private_key_file) != 1)
		die('Unexpected private_key_file configuration in mods-enabled/eap (expected exactly one entry)');

	if (length(found.ca_file) != 1)
		die('Unexpected ca_file configuration in mods-enabled/eap (expected exactly one entry)');

	let certificate_file, private_key_file, ca_file;

	try {
		certificate_file = parse_config_scalar(found.certificate_file[0].raw);
		private_key_file = parse_config_scalar(found.private_key_file[0].raw);
		ca_file = parse_config_scalar(found.ca_file[0].raw);
	}
	catch (e) {
		die('Failed to parse EAP certificate path: ' + error_message(e));
	}

	if (!in_list(SERVER_PATH_VALUES, certificate_file) ||
	    !in_list(SERVER_PATH_VALUES, private_key_file))
		die('EAP certificate_file / private_key_file does not point to default certs/server.pem');

	if (!in_list(CA_PATH_VALUES, ca_file))
		die('EAP ca_file does not point to default certs/ca.pem');

	let password = null;

	if (length(found.private_key_password) > 1)
		die('Multiple private_key_password entries in mods-enabled/eap are not supported');

	if (length(found.private_key_password) == 1) {
		let value;

		try {
			value = parse_config_scalar(found.private_key_password[0].raw);
		}
		catch (e) {
			die('Failed to parse EAP private_key_password: ' + error_message(e));
		}

		if (value != '') {
			if (index(value, '${') >= 0 || index(value, '%{') >= 0)
				die('Variable references in EAP private_key_password are not supported');

			if (match(value, CONTROL_CHAR_RE))
				die('Control characters in EAP private_key_password are not supported');

			password = value;
		}
	}

	return {
		password,
		password_present: password != null
	};
}

function cert_temp_dir() {
	// fs.mkdtemp was added to ucode after 2025.07.18; use the helper
	// command instead so the backend also works on the older router ucode.
	const res = run_cmd('mktemp -d /tmp/freeradius3-luci-cert.XXXXXX');
	const dir = trim(res.output);

	if (res.rc != 0 || dir == '')
		die('Unable to create temporary directory for certificate processing');

	chmod(dir, 0o700);

	return dir;
}

function cleanup_temp_dir(dir) {
	if (dir == null)
		return;

	try {
		for (let path in (glob(dir + '/*') ?? []))
			unlink(path);
	}
	catch (e) {
	}

	try {
		rmdir(dir);
	}
	catch (e) {
	}
}

function temp_write(dir, name, content, mode) {
	const path = dir + '/' + name;

	if (writefile(path, content) == null)
		die(`Failed to write temporary file: ${name}`);

	if (mode != null && !chmod(path, mode))
		die(`Failed to set temporary file permissions: ${name}`);

	return path;
}

function cert_parse_x509(text) {
	const info = {
		subject: '',
		issuer: '',
		not_before: '',
		not_after: '',
		fingerprint: ''
	};

	for (let line in split(text ?? '', '\n')) {
		const l = trim(line);
		let m;

		m = match(l, /^subject=(.*)$/);
		if (m) {
			info.subject = trim(m[1]);
			continue;
		}

		m = match(l, /^issuer=(.*)$/);
		if (m) {
			info.issuer = trim(m[1]);
			continue;
		}

		m = match(l, /^notBefore=(.*)$/);
		if (m) {
			info.not_before = trim(m[1]);
			continue;
		}

		m = match(l, /^notAfter=(.*)$/);
		if (m) {
			info.not_after = trim(m[1]);
			continue;
		}

		if (match(lc(l), /^sha256 fingerprint=/)) {
			const eq = index(l, '=');

			if (eq >= 0)
				info.fingerprint = trim(substr(l, eq + 1));
		}
	}

	return info;
}

function cert_parse_san(text) {
	let grab = false;
	const parts = [];

	for (let line in split(text ?? '', '\n')) {
		const l = trim(line);

		if (l == '' || l == 'No extensions in certificate')
			continue;

		if (match(l, /^X509v3 Subject Alternative Name:/)) {
			grab = true;
			continue;
		}

		if (grab)
			push(parts, l);
	}

	return length(parts) ? join(' ', parts) : null;
}

function cert_read_info(path) {
	const r = run_cmd(`${OPENSSL} x509 -in ${shellquote(path)} -noout -subject -issuer -dates -fingerprint -sha256 -nameopt RFC2253 2>&1`);

	if (r.rc != 0) {
		const out = clip_output(r.output, 1024);

		return {
			valid: false,
			present: false,
			error: trim(out.text)
		};
	}

	const info = cert_parse_x509(r.output);

	info.valid = true;
	info.present = true;

	const san = run_cmd(`${OPENSSL} x509 -in ${shellquote(path)} -noout -ext subjectAltName 2>&1`);

	info.san = (san.rc == 0) ? cert_parse_san(san.output) : null;

	const exp = run_cmd(`${OPENSSL} x509 -in ${shellquote(path)} -noout -checkend 0 2>&1`);

	info.expired = (exp.rc == 1);

	return info;
}

function extract_pem_block(text, label) {
	const begin = `-----BEGIN ${label}-----`;
	const end = `-----END ${label}-----`;
	const s = index(text ?? '', begin);

	if (s < 0)
		return null;

	const e = index(text, end);

	if (e < s)
		return null;

	return substr(text, s, e + length(end) - s);
}

function check_key_load(path, password) {
	let dir = null;
	let result;

	try {
		let passin = '-passin pass:';

		if (password != null && password != '') {
			dir = cert_temp_dir();
			const pw = temp_write(dir, 'pw.check', password + '\n', 0o600);

			passin = `-passin file:${shellquote(pw)}`;
		}

		const r = run_cmd(`${OPENSSL} pkey -in ${shellquote(path)} ${passin} -noout 2>&1`);
		const out = clip_output(r.output, 1024);

		result = {
			ok: r.rc == 0,
			error: (r.rc == 0) ? null : trim(out.text)
		};
	}
	catch (e) {
		result = { ok: false, error: error_message(e) };
	}

	cleanup_temp_dir(dir);

	return result;
}

function prepare_certificates(ca_pem, cert_pem, key_pem, key_password) {
	let dir = null;
	let result = null;

	try {
		if (type(ca_pem) != 'string')
			die('Please provide a CA certificate (PEM)');

		if (type(cert_pem) != 'string')
			die('Please provide a server certificate chain (PEM)');

		if (type(key_pem) != 'string')
			die('Please provide a server private key (PEM)');

		if (key_password == null)
			key_password = '';

		if (type(key_password) != 'string')
			die('Invalid private key password format');

		if (!valid_text(key_password, MAX_KEY_PASSWORD_LENGTH))
			die('Private key password cannot contain control characters');

		if (length(key_password) > MAX_KEY_PASSWORD_LENGTH)
			die('Private key password cannot exceed 256 characters');

		ca_pem = trim(ca_pem);
		cert_pem = trim(cert_pem);
		key_pem = trim(key_pem);

		if (length(ca_pem) == 0 || length(ca_pem) > MAX_PEM_SIZE)
			die('CA certificate is empty or exceeds 64 KB');

		if (length(cert_pem) == 0 || length(cert_pem) > MAX_PEM_SIZE)
			die('Server certificate chain is empty or exceeds 64 KB');

		if (length(key_pem) == 0 || length(key_pem) > MAX_PEM_SIZE)
			die('Server private key is empty or exceeds 64 KB');

		if (index(ca_pem, '-----BEGIN CERTIFICATE-----') < 0 || index(ca_pem, 'PRIVATE KEY') >= 0)
			die('CA certificate must be a PEM file containing only certificates');

		if (index(cert_pem, '-----BEGIN CERTIFICATE-----') < 0 || index(cert_pem, 'PRIVATE KEY') >= 0)
			die('Server certificate chain must be a PEM file containing only certificates');

		if (index(key_pem, 'PRIVATE KEY') < 0 || index(key_pem, 'CERTIFICATE') >= 0)
			die('Server private key must be a PEM file containing only a private key');

		if (!access(OPENSSL))
			die('/usr/bin/openssl not found; install openssl-util');

		const eap = eap_cert_config();

		dir = cert_temp_dir();

		const ca_in = temp_write(dir, 'ca.in', ca_pem + '\n', 0o600);
		const chain_in = temp_write(dir, 'chain.in', cert_pem + '\n', 0o600);
		const key_in = temp_write(dir, 'key.in', key_pem + '\n', 0o600);

		const ca_info = cert_read_info(ca_in);

		if (!ca_info.valid)
			die('Unable to parse CA certificate');

		const server_info = cert_read_info(chain_in);

		if (!server_info.valid)
			die('Unable to parse server certificate chain');

		let passin = '-passin pass:';

		if (key_password != '') {
			const pw_user = temp_write(dir, 'pw.user', key_password + '\n', 0o600);

			passin = `-passin file:${shellquote(pw_user)}`;
		}

		const plain_key = dir + '/key.plain';
		let r = run_cmd(`${OPENSSL} pkey -in ${shellquote(key_in)} ${passin} -out ${shellquote(plain_key)} 2>&1`);

		if (r.rc != 0)
			cert_command_failed('Unable to decrypt server private key or unsupported format (check password)', r.output);

		r = run_cmd(`${OPENSSL} x509 -in ${shellquote(chain_in)} -noout -pubkey 2>&1`);

		if (r.rc != 0)
			cert_command_failed('Unable to extract public key from server certificate', r.output);

		const cert_pub = extract_pem_block(r.output, 'PUBLIC KEY');

		r = run_cmd(`${OPENSSL} pkey -in ${shellquote(plain_key)} -pubout 2>&1`);

		if (r.rc != 0)
			cert_command_failed('Unable to extract public key from server private key', r.output);

		const key_pub = extract_pem_block(r.output, 'PUBLIC KEY');

		if (cert_pub == null || key_pub == null || cert_pub != key_pub)
			die('Server private key does not match server certificate');

		let final_key = null;
		let pw_expected_path = null;

		if (eap.password_present) {
			pw_expected_path = temp_write(dir, 'pw.expected', eap.password + '\n', 0o600);

			const final_key_path = dir + '/key.final';

			r = run_cmd(`${OPENSSL} pkey -in ${shellquote(plain_key)} -aes256 -passout file:${shellquote(pw_expected_path)} -out ${shellquote(final_key_path)} 2>&1`);

			if (r.rc != 0)
				cert_command_failed('Failed to re-encrypt private key according to EAP configuration', r.output);

			final_key = readfile(final_key_path);
		}
		else {
			final_key = readfile(plain_key);
		}

		if (final_key == null)
			die('Failed to read processed private key');

		final_key = trim(final_key);

		if (index(final_key, 'PRIVATE KEY') < 0)
			die('Unexpected format in processed private key');

		const server_pem = cert_pem + '\n' + final_key + '\n';
		const ca_out = ca_pem + '\n';

		const server_final = temp_write(dir, 'server.final', server_pem, 0o600);
		const ca_final = temp_write(dir, 'ca.final', ca_out, 0o600);

		r = run_cmd(`${OPENSSL} x509 -in ${shellquote(server_final)} -noout 2>&1`);

		if (r.rc != 0)
			cert_command_failed('Failed to parse certificate in combined server.pem', r.output);

		const final_passin = eap.password_present
			? `-passin file:${shellquote(pw_expected_path)}`
			: '-passin pass:';

		r = run_cmd(`${OPENSSL} pkey -in ${shellquote(server_final)} ${final_passin} -noout 2>&1`);

		if (r.rc != 0)
			cert_command_failed('Failed to read private key from combined server.pem (EAP password mismatch)', r.output);

		r = run_cmd(`${OPENSSL} x509 -in ${shellquote(ca_final)} -noout 2>&1`);

		if (r.rc != 0)
			cert_command_failed('Unable to parse CA certificate', r.output);

		result = {
			ok: true,
			ca_pem: ca_out,
			server_pem,
			ca_info,
			server_info,
			key_encrypted: eap.password_present
		};
	}
	catch (e) {
		result = {
			ok: false,
			error: error_message(e)
		};
	}

	cleanup_temp_dir(dir);

	return result;
}

function rollback_cert_apply(snaps, was_running, service_touched) {
	const errors = [];

	for (let i = length(snaps) - 1; i >= 0; i--) {
		try {
			restore_file(snaps[i]);
		}
		catch (e) {
			push(errors, error_message(e));
		}
	}

	if (service_touched && was_running) {
		try {
			run_init('restart');

			if (!wait_for_service(true, 10))
				push(errors, 'Previous certificates restored, but service failed to restart');
		}
		catch (e) {
			push(errors, 'Failed to restore previous service state: ' + error_message(e));
		}
	}

	return errors;
}

function cert_apply(args) {
	if (type(args) != 'object')
		args = {};

	if (!access(RADIUSD))
		return failure('/usr/sbin/radiusd not found; install freeradius3-default first');

	if (!access(INIT))
		return failure('/etc/init.d/radiusd not found; install freeradius3 first');

	const prep = prepare_certificates(
		args.ca_pem ?? '',
		args.cert_pem ?? '',
		args.key_pem ?? '',
		args.key_password ?? ''
	);

	if (!prep.ok)
		return prep;

	const was_running = service_running();
	const snaps = [
		snapshot_file(CA_FILE, 0o644, false),
		snapshot_file(SERVER_FILE, 0o600, false),
		snapshot_file(CERT_MARKER, 0o600, false)
	];
	let service_touched = false;

	try {
		if (!ensure_dir(CERTS_DIR))
			die('Unable to create /etc/freeradius3/certs');

		if (!write_file(CA_FILE, prep.ca_pem, 0o644))
			die('Failed to write CA certificate');

		if (!write_file(SERVER_FILE, prep.server_pem, 0o600))
			die('Failed to write server certificate and private key');

		const chk = run_config_check();
		const chk_out = clip_output(chk.output, CHECK_OUTPUT_LIMIT);

		if (chk.rc != 0) {
			const rb_errors = rollback_cert_apply(snaps, was_running, false);

			return {
				ok: false,
				error: 'FreeRADIUS configuration check failed',
				rc: chk.rc,
				check_output: chk_out.text,
				check_truncated: chk_out.truncated,
				rolled_back: length(rb_errors) == 0,
				rollback_errors: rb_errors,
				running: service_running()
			};
		}

		if (was_running) {
			service_touched = true;

			const rs = restart_service_checked();

			if (!rs.ok) {
				const rs_out = clip_output(rs.output, ACTION_OUTPUT_LIMIT);
				const rb_errors = rollback_cert_apply(snaps, was_running, service_touched);

				return {
					ok: false,
					error: 'New certificates passed check but service restart failed; rolled back',
					rc: rs.rc,
					check_output: chk_out.text,
					check_truncated: chk_out.truncated,
					service_output: rs_out.text,
					service_output_truncated: rs_out.truncated,
					rolled_back: length(rb_errors) == 0,
					rollback_errors: rb_errors,
					running: service_running()
				};
			}
		}

		const warnings = [];

		if (snaps[0].exists || snaps[1].exists) {
			try {
				if (!ensure_dir(CERTS_BACKUP_DIR))
					die('Unable to create certificate backup directory');

				if (snaps[0].exists &&
				    !write_file(CERTS_BACKUP_DIR + '/ca.pem', snaps[0].content, 0o644))
					die('Failed to back up previous CA certificate');

				if (snaps[1].exists &&
				    !write_file(CERTS_BACKUP_DIR + '/server.pem', snaps[1].content, 0o600))
					die('Failed to back up previous server certificate');
			}
			catch (e) {
				push(warnings, 'Failed to back up previous certificates: ' + error_message(e));
			}
		}

		try {
			if (!ensure_dir(LUCI_DIR))
				die('Unable to create /etc/freeradius3/luci');

			const marker = sprintf('%J\n', {
				ca_fingerprint: prep.ca_info.fingerprint,
				server_fingerprint: prep.server_info.fingerprint
			});

			if (!write_file(CERT_MARKER, marker, 0o600))
				die('Failed to write certificate status marker');
		}
		catch (e) {
			push(warnings, 'Failed to save certificate status marker: ' + error_message(e));
		}

		return {
			ok: true,
			applied: true,
			restarted: was_running,
			running: service_running(),
			enabled: service_enabled(),
			key_encrypted: prep.key_encrypted,
			ca: prep.ca_info,
			server: prep.server_info,
			warnings,
			check_output: chk_out.text,
			check_truncated: chk_out.truncated
		};
	}
	catch (e) {
		const rb_errors = rollback_cert_apply(snaps, was_running, service_touched);

		return {
			ok: false,
			error: 'Failed to apply certificates: ' + error_message(e),
			rolled_back: length(rb_errors) == 0,
			rollback_errors: rb_errors,
			running: service_running()
		};
	}
}

function cert_status() {
	if (!access(OPENSSL))
		return failure('/usr/bin/openssl not found; install openssl-util');

	const result = {
		ok: true,
		eap: {
			ok: false,
			error: null,
			password_protected: false
		},
		ca: {
			present: false,
			valid: false
		},
		server: {
			present: false,
			valid: false,
			key_ok: null
		},
		managed: false,
		backup: {
			ca: false,
			server: false
		}
	};
	let eap_password = null;

	try {
		const eap = eap_cert_config();

		result.eap = {
			ok: true,
			error: null,
			password_protected: eap.password_present
		};
		eap_password = eap.password;
	}
	catch (e) {
		result.eap = {
			ok: false,
			error: error_message(e),
			password_protected: false
		};
	}

	if (access(CA_FILE) == true) {
		const info = cert_read_info(CA_FILE);

		info.present = true;
		result.ca = info;
	}

	if (access(SERVER_FILE) == true) {
		const info = cert_read_info(SERVER_FILE);

		info.present = true;
		info.key_ok = null;

		const content = readfile(SERVER_FILE) ?? '';

		info.key_encrypted = (index(content, 'ENCRYPTED PRIVATE KEY') >= 0 ||
		                      index(content, 'Proc-Type: 4,ENCRYPTED') >= 0);

		if (info.valid && result.eap.ok) {
			const key = check_key_load(SERVER_FILE, eap_password);

			info.key_ok = key.ok;

			if (!key.ok)
				info.key_error = key.error;
		}
		else if (info.valid) {
			info.key_error = 'Incompatible EAP configuration; unable to verify private key';
		}

		result.server = info;
	}

	if (result.ca.valid && result.server.valid) {
		const marker_raw = readfile(CERT_MARKER);

		if (marker_raw != null) {
			try {
				const marker = json(marker_raw);

				result.managed = (marker.ca_fingerprint == result.ca.fingerprint &&
				                  marker.server_fingerprint == result.server.fingerprint);
			}
			catch (e) {
				result.managed = false;
			}
		}
	}

	result.backup = {
		ca: access(CERTS_BACKUP_DIR + '/ca.pem') == true,
		server: access(CERTS_BACKUP_DIR + '/server.pem') == true
	};

	return result;
}

function cert_get_ca() {
	const pem = readfile(CA_FILE);

	if (pem == null)
		return failure('No CA certificate installed');

	if (length(pem) > MAX_PEM_SIZE)
		return failure('CA certificate file is too large');

	return { ok: true, pem };
}

function call_cert_status() {
	try {
		return cert_status();
	}
	catch (e) {
		return failure(e);
	}
}

function call_cert_ca() {
	try {
		return cert_get_ca();
	}
	catch (e) {
		return failure(e);
	}
}

function call_cert_apply(request) {
	try {
		return cert_apply(request?.args);
	}
	catch (e) {
		return failure(e);
	}
}

// --- Logs and accounting sessions ---

function log_file_config() {
	const content = readfile(RADIUSD_CONF);

	if (content == null)
		return { ok: false, error: '/etc/freeradius3/radiusd.conf not found' };

	const found = read_active_assignments(content, ['logdir', 'destination', 'file']);

	if (length(found.destination) > 1)
		return { ok: false, error: 'Multiple destination entries in radiusd.conf; unable to determine log target' };

	if (length(found.file) > 1)
		return { ok: false, error: 'Multiple file entries in radiusd.conf; unable to determine log file' };

	let destination = 'files';

	if (length(found.destination) == 1) {
		try {
			destination = parse_config_scalar(found.destination[0].raw);
		}
		catch (e) {
			return { ok: false, error: 'Failed to parse log destination: ' + error_message(e) };
		}
	}

	if (destination != 'files')
		return {
			ok: false,
			destination,
			error: `Log destination is ${destination}; only file logging is supported`
		};

	let logdir = '/var/log';

	if (length(found.logdir) == 1) {
		try {
			logdir = parse_config_scalar(found.logdir[0].raw);
		}
		catch (e) {
			return { ok: false, error: 'Failed to parse logdir: ' + error_message(e) };
		}
	}

	if (logdir == '' || substr(logdir, 0, 1) != '/' ||
	    index(logdir, '${') >= 0 || index(logdir, '%{') >= 0)
		return { ok: false, error: 'logdir in radiusd.conf is not a direct absolute path' };

	if (length(found.file) == 0) {
		return {
			ok: true,
			path: logdir + '/radius.log',
			destination,
			source: 'fallback'
		};
	}

	let file;

	try {
		file = parse_config_scalar(found.file[0].raw);
	}
	catch (e) {
		return { ok: false, error: 'Failed to parse log file path: ' + error_message(e) };
	}

	if (file == '')
		return { ok: false, error: 'Log file path in radiusd.conf is empty' };

	if (index(file, '${logdir}') >= 0)
		file = replace(file, '${logdir}', logdir);

	if (index(file, '${') >= 0 || index(file, '%{') >= 0)
		return { ok: false, error: 'Log file path contains an unsupported variable reference' };

	if (substr(file, 0, 1) != '/')
		file = logdir + '/' + file;

	return {
		ok: true,
		path: file,
		destination,
		source: 'config'
	};
}

function get_log() {
	const cfg = log_file_config();

	if (!cfg.ok)
		return failure(cfg.error);

	const exists = access(cfg.path) == true;

	if (!exists) {
		return {
			ok: true,
			path: cfg.path,
			destination: cfg.destination,
			source: cfg.source,
			exists: false,
			content: '',
			lines: LOG_TAIL_LINES,
			truncated: false
		};
	}

	const r = run_cmd(`tail -n ${LOG_TAIL_LINES} ${shellquote(cfg.path)} 2>&1`);

	if (r.rc != 0) {
		const detail = trim(clip_output(r.output, 1024).text);

		return failure(detail == '' ? 'Failed to read log file' : `Failed to read log file: ${detail}`);
	}

	const out = clip_output(r.output, LOG_OUTPUT_LIMIT);

	return {
		ok: true,
		path: cfg.path,
		destination: cfg.destination,
		source: cfg.source,
		exists: true,
		content: out.text,
		lines: LOG_TAIL_LINES,
		truncated: out.truncated
	};
}

function parse_detail_value(value) {
	value = trim(to_string(value));

	if (length(value) >= 2) {
		const first = substr(value, 0, 1);
		const last = substr(value, length(value) - 1, 1);

		if ((first == '"' && last == '"') || (first == "'" && last == "'"))
			value = substr(value, 1, length(value) - 2);
	}

	return value;
}

function drop_first_detail_record(content) {
	const lines = split(content ?? '', '\n');
	let i = 0;

	while (i < length(lines) && trim(lines[i]) != '')
		i++;

	if (i >= length(lines))
		return '';

	i++;

	const out = [];

	for (; i < length(lines); i++)
		push(out, lines[i]);

	return join('\n', out);
}

function detail_octets(fields, base) {
	let value = to_uint(fields[base + '-Octets'] ?? '');

	if (fields[base + '-Gigawords'] != null)
		value += to_uint(fields[base + '-Gigawords']) * 4294967296;

	return value;
}

function new_detail_session(key) {
	return {
		key,
		user: '',
		nas: '',
		nas_id: '',
		mac: '',
		ip: '',
		session_id: '',
		unique_id: '',
		started_at: null,
		last_update: '',
		active: false,
		input: 0,
		output: 0,
		session_time: 0
	};
}

function detail_date_key(timestamp) {
	const raw = split(trim(to_string(timestamp ?? '')), ' ');
	const parts = [];

	for (let p in raw)
		if (p != '')
			push(parts, p);

	if (length(parts) < 5)
		return '';

	const months = {
		Jan: '01', Feb: '02', Mar: '03', Apr: '04', May: '05', Jun: '06',
		Jul: '07', Aug: '08', Sep: '09', Oct: '10', Nov: '11', Dec: '12'
	};
	const month = months[parts[1]];
	const day = to_uint(parts[2]);
	const year = to_uint(parts[4]);

	if (month == null || day < 1 || day > 31 || year < 1970)
		return '';

	return sprintf('%04d-%s-%02d', year, month, day);
}

function add_day_traffic(map, key, date, input, output, session_time) {
	if (key == '' || date == '')
		return;

	let days = map[key];

	if (days == null) {
		days = {};
		map[key] = days;
	}

	let d = days[date];

	if (d == null) {
		d = { input_octets: 0, output_octets: 0, session_time: 0 };
		days[date] = d;
	}

	d.input_octets += input;
	d.output_octets += output;
	d.session_time += session_time;
}

function day_list(days) {
	const out = [];

	for (let date in (days ?? {})) {
		const d = days[date] ?? {};

		push(out, {
			date,
			input_octets: to_uint(d.input_octets ?? 0),
			output_octets: to_uint(d.output_octets ?? 0),
			session_time: to_uint(d.session_time ?? 0)
		});
	}

	return sort(out, (a, b) => {
		if (a.date < b.date)
			return 1;

		if (a.date > b.date)
			return -1;

		return 0;
	});
}

function apply_detail_record(state, rec, changes) {
	const f = rec.fields;

	if (length(keys(f)) == 0)
		return;

	const status = lc(trim(f['Acct-Status-Type'] ?? ''));

	if (status != 'start' && status != 'interim-update' && status != 'stop')
		return;

	if (state.days == null)
		state.days = {};

	if (state.mac_days == null)
		state.mac_days = {};

	const user = f['User-Name'] ?? '';
	const nas = f['NAS-IP-Address'] ?? f['NAS-IPv6-Address'] ?? f['Packet-Src-IP-Address'] ?? '';
	const session_id = f['Acct-Session-Id'] ?? '';
	const unique_id = f['Acct-Unique-Session-Id'] ?? '';
	const timestamp = rec.timestamp ?? '';

	let key;

	if (unique_id != '')
		key = 'u:' + unique_id;
	else if (session_id != '')
		key = 's:' + nas + '|' + session_id;
	else
		key = 'f:' + user + '|' + (f['Calling-Station-Id'] ?? '') + '|' + timestamp;

	let s = state.sessions[key];
	const is_new = (s == null);
	const was_active = (s != null && s.active);

	if (status == 'start') {
		if (!is_new && was_active)
			return;

		s = new_detail_session(key);
		s.started_at = timestamp;
		state.sessions[key] = s;
	}
	else if (status == 'interim-update') {
		if (!is_new && !was_active)
			return;

		if (is_new) {
			s = new_detail_session(key);
			state.sessions[key] = s;
		}
	}
	else {
		if (is_new) {
			s = new_detail_session(key);
			state.sessions[key] = s;
		}
	}

	if (user != '')
		s.user = user;

	if (nas != '')
		s.nas = nas;

	if (f['NAS-Identifier'] != null)
		s.nas_id = f['NAS-Identifier'];

	if (f['Calling-Station-Id'] != null)
		s.mac = f['Calling-Station-Id'];

	if (f['Framed-IP-Address'] != null)
		s.ip = f['Framed-IP-Address'];

	if (session_id != '')
		s.session_id = session_id;

	if (unique_id != '')
		s.unique_id = unique_id;

	const prev_input = s.input;
	const prev_output = s.output;
	const prev_time = s.session_time;
	let input = s.input;
	let output = s.output;
	let session_time = s.session_time;

	if (f['Acct-Input-Octets'] != null || f['Acct-Input-Gigawords'] != null)
		input = detail_octets(f, 'Acct-Input');

	if (f['Acct-Output-Octets'] != null || f['Acct-Output-Gigawords'] != null)
		output = detail_octets(f, 'Acct-Output');

	if (f['Acct-Session-Time'] != null)
		session_time = to_uint(f['Acct-Session-Time']);

	const delta_input = (input >= prev_input) ? input - prev_input : input;
	const delta_output = (output >= prev_output) ? output - prev_output : output;
	const delta_time = (session_time >= prev_time) ? session_time - prev_time : session_time;
	const date = detail_date_key(timestamp);

	if (date != '' && (delta_input > 0 || delta_output > 0 || delta_time > 0)) {
		if (s.user != '') {
			add_day_traffic(state.days, s.user, date, delta_input, delta_output, delta_time);

			if (changes != null) {
				if (changes.days[s.user] == null)
					changes.days[s.user] = {};

				changes.days[s.user][date] = state.days[s.user][date];
			}
		}

		if (s.mac != '') {
			add_day_traffic(state.mac_days, s.mac, date, delta_input, delta_output, delta_time);

			if (changes != null) {
				if (changes.mac_days[s.mac] == null)
					changes.mac_days[s.mac] = {};

				changes.mac_days[s.mac][date] = state.mac_days[s.mac][date];
			}
		}
	}

	s.input = input;
	s.output = output;
	s.session_time = session_time;
	s.last_update = timestamp;
	s.active = (status != 'stop');

	if (changes != null)
		changes.sessions[key] = s;
}

function parse_detail_content(content, state, changes) {
	let rec = null;
	let consumed = 0;
	let pos = 0;

	for (let raw in split(content ?? '', '\n')) {
		const line_end = pos + length(raw) + 1;

		if (trim(raw) == '') {
			if (rec != null) {
				apply_detail_record(state, rec, changes);
				rec = null;
			}

			consumed = line_end;
			pos = line_end;
			continue;
		}

		const eq = index(raw, '=');

		if (eq < 0) {
			rec = {
				timestamp: trim(raw),
				fields: {}
			};
			pos = line_end;
			continue;
		}

		if (rec == null) {
			pos = line_end;
			continue;
		}

		const key = trim(substr(raw, 0, eq));
		const value = trim(substr(raw, eq + 1));

		if (key != '')
			rec.fields[key] = parse_detail_value(value);

		pos = line_end;
	}

	const total = length(content ?? '');

	return (consumed > total) ? total : consumed;
}

function radacct_dir() {
	try {
		const content = readfile(RADIUSD_CONF);

		if (content != null) {
			const found = read_active_assignments(content, ['radacctdir']);

			if (length(found.radacctdir) == 1) {
				const dir = parse_config_scalar(found.radacctdir[0].raw);

				if (dir != '' && substr(dir, 0, 1) == '/' &&
				    index(dir, '${') < 0 && index(dir, '%{') < 0)
					return dir;
			}
		}
	}
	catch (e) {
	}

	return DEFAULT_RADACCT_DIR;
}

function new_session_state() {
	return {
		version: DETAIL_STATE_VERSION,
		seq: 0,
		files: {},
		sessions: {},
		days: {},
		mac_days: {}
	};
}

function apply_journal_event(state, ev) {
	if (ev == null || type(ev) != 'object')
		return;

	const seq = to_uint(ev.seq ?? 0);

	if (seq <= to_uint(state.seq ?? 0))
		return;

	const deleted = {};

	for (let p in (ev.deleted_files ?? []))
		deleted[p] = true;

	for (let p in (ev.files ?? {})) {
		const e = ev.files[p];

		if (e != null)
			state.files[p] = { offset: to_uint(e.offset ?? 0) };
	}

	if (length(keys(deleted)) > 0) {
		const kept = {};

		for (let p in state.files)
			if (!deleted[p])
				kept[p] = state.files[p];

		state.files = kept;
	}

	for (let key in (ev.sessions ?? {}))
		state.sessions[key] = ev.sessions[key];

	for (let user in (ev.days ?? {})) {
		let user_days = state.days[user];

		if (user_days == null) {
			user_days = {};
			state.days[user] = user_days;
		}

		for (let date in ev.days[user])
			user_days[date] = ev.days[user][date];
	}

	for (let mac in (ev.mac_days ?? {})) {
		let mac_days = state.mac_days[mac];

		if (mac_days == null) {
			mac_days = {};
			state.mac_days[mac] = mac_days;
		}

		for (let date in ev.mac_days[mac])
			mac_days[date] = ev.mac_days[mac][date];
	}

	state.seq = seq;
}

function load_session_state(path, journal_path) {
	let state = new_session_state();
	const content = readfile(path);

	if (content != null) {
		let data;

		try {
			data = json(content);
		}
		catch (e) {
			die(`Accounting state file is corrupted: ${path}`);
		}

		if (data == null || type(data) != 'object')
			die(`Accounting state file is corrupted: ${path}`);

		state = {
			version: DETAIL_STATE_VERSION,
			seq: to_uint(data.seq ?? 0),
			files: (type(data.files) == 'object') ? data.files : {},
			sessions: (type(data.sessions) == 'object') ? data.sessions : {},
			days: (type(data.days) == 'object') ? data.days : {},
			mac_days: (type(data.mac_days) == 'object') ? data.mac_days : {}
		};
	}

	const journal = readfile(journal_path);

	if (journal != null) {
		for (let raw in split(journal, '\n')) {
			const line = trim(raw);

			if (line == '')
				continue;

			let ev;

			try {
				ev = json(line);
			}
			catch (e) {
				continue;
			}

			apply_journal_event(state, ev);
		}
	}

	return state;
}

function save_snapshot(path, state) {
	return write_file(path, sprintf('%J', state) + '\n', 0o600);
}

function append_journal(path, event) {
	if (!access(path)) {
		if (writefile(path, '') == null)
			return false;

		chmod(path, 0o600);
	}

	const line = sprintf('%J', event) + '\n';
	const proc = popen(`cat >> ${shellquote(path)}`, 'w');

	if (proc) {
		let ok = false;

		try {
			proc.write(line);
			ok = true;
		}
		catch (e) {
			ok = false;
		}

		const rc = proc.close();

		if (ok && rc == 0)
			return true;
	}

	const r = run_cmd(`printf '%s' ${shellquote(line)} >> ${shellquote(path)} 2>/dev/null`);

	return r.rc == 0;
}

function compact_state(settings, state) {
	if (!save_snapshot(settings.state_path, state))
		return false;

	if (!write_file(settings.journal_path, '', 0o600))
		return false;

	return true;
}

function session_settings() {
	let main = {};

	try {
		const uc = cursor();

		uc.load(CONFIG);
		main = uc.get_all(CONFIG, 'main') ?? {};
	}
	catch (e) {
		main = {};
	}

	let state_dir = trim(to_string(main.state_dir ?? ''));

	if (state_dir == '' || substr(state_dir, 0, 1) != '/' || !valid_text(state_dir, 256))
		state_dir = DEFAULT_ACCT_STATE_DIR;

	while (length(state_dir) > 1 && substr(state_dir, length(state_dir) - 1, 1) == '/')
		state_dir = substr(state_dir, 0, length(state_dir) - 1);

	const raw_history = trim(to_string(main.history_days ?? ''));
	let history_days = to_uint(raw_history);

	if (raw_history == '' || history_days > 3650)
		history_days = DEFAULT_HISTORY_DAYS;

	return {
		state_dir,
		state_path: state_dir + '/' + ACCT_STATE_FILE,
		journal_path: state_dir + '/' + JOURNAL_FILE,
		delete_detail: (main.delete_detail == '1' || main.delete_detail == true),
		history_days
	};
}

function history_cutoff(days) {
	if (days <= 0)
		return '';

	const cutoff = time() - days * 86400;
	const r = run_cmd(`date -d @${cutoff} +%Y-%m-%d 2>/dev/null`);
	const d = trim(r.output ?? '');

	if (match(d, /^[0-9]{4}-[0-9]{2}-[0-9]{2}$/) == null)
		return '';

	return d;
}

function prune_day_map(map, cutoff) {
	let changed = false;
	const kept = {};

	for (let key in map) {
		const dates = map[key];
		const k = {};

		for (let date in dates) {
			if (date >= cutoff)
				k[date] = dates[date];
			else
				changed = true;
		}

		if (length(keys(k)) > 0)
			kept[key] = k;
	}

	return { map: kept, changed };
}

function prune_state(state, cutoff) {
	let changed = false;
	const sessions = {};

	for (let key in state.sessions) {
		const s = state.sessions[key];

		if (s.active) {
			sessions[key] = s;
			continue;
		}

		const d = detail_date_key(s.last_update ?? s.started_at ?? '');

		if (d != '' && d < cutoff) {
			changed = true;
			continue;
		}

		sessions[key] = s;
	}

	if (length(keys(sessions)) != length(keys(state.sessions)))
		changed = true;

	state.sessions = sessions;

	const days = prune_day_map(state.days ?? {}, cutoff);

	if (days.changed)
		changed = true;

	state.days = days.map;

	const mac_days = prune_day_map(state.mac_days ?? {}, cutoff);

	if (mac_days.changed)
		changed = true;

	state.mac_days = mac_days.map;

	return changed;
}

function list_detail_files() {
	const dir = radacct_dir();
	let files = [];

	for (let pattern in [dir + '/*/detail-*', dir + '/detail-*']) {
		for (let p in (glob(pattern) ?? [])) {
			const st = stat(p);

			if (st?.type == 'file')
				push(files, {
					path: p,
					size: st.size ?? 0,
					mtime: st.mtime ?? 0
				});
		}
	}

	files = sort(files, (a, b) => {
		if (a.mtime != b.mtime)
			return a.mtime - b.mtime;

		if (a.path < b.path)
			return -1;

		if (a.path > b.path)
			return 1;

		return 0;
	});

	return { dir, files };
}

function read_detail_new(path, offset, limit, size) {
	if (limit <= 0)
		return '';

	if (offset == 0 && size <= limit) {
		const content = readfile(path);

		if (content == null)
			return null;

		return (length(content) > limit) ? substr(content, 0, limit) : content;
	}

	const r = run_cmd(`tail -c +${offset + 1} ${shellquote(path)} 2>/dev/null | head -c ${limit}`);

	if (r.rc != 0)
		return null;

	return r.output;
}

function new_session_changes() {
	return {
		files: {},
		deleted_files: [],
		sessions: {},
		days: {},
		mac_days: {}
	};
}

function changes_pending(changes) {
	return length(keys(changes.files)) > 0 ||
	       length(keys(changes.sessions)) > 0 ||
	       length(keys(changes.days)) > 0 ||
	       length(keys(changes.mac_days)) > 0 ||
	       length(changes.deleted_files) > 0;
}

function make_journal_event(state, changes) {
	return {
		seq: to_uint(state.seq ?? 0) + 1,
		files: changes.files,
		deleted_files: changes.deleted_files,
		sessions: changes.sessions,
		days: changes.days,
		mac_days: changes.mac_days
	};
}

function acquire_session_lock(dir) {
	const path = dir + '/.sessions.lock';

	for (let i = 0; i < 40; i++) {
		if (!access(path)) {
			if (mkdir(path, 0o700) != null)
				return path;
		}
		else {
			const st = stat(path);

			if (st != null && (st.mtime ?? 0) < time() - 60) {
				try {
					rmdir(path);
				}
				catch (e) {
				}

				continue;
			}
		}

		run_cmd('sleep 1');
	}

	return null;
}

function get_sessions_locked(settings) {
	const listing = list_detail_files();
	const dir = listing.dir;
	const files = listing.files;
	const state = load_session_state(settings.state_path, settings.journal_path);
	const active_path = (length(files) > 0) ? files[length(files) - 1].path : '';
	const changes = new_session_changes();
	let remaining = MAX_DETAIL_READ;
	let bytes_read = 0;
	let read_fail = 0;
	let deleted = 0;

	if (!ensure_dir(settings.state_dir))
		die(`Unable to create accounting directory: ${settings.state_dir}`);

	for (let f in files) {
		const entry = state.files[f.path];
		let offset = to_uint(entry?.offset ?? 0);

		if (offset > f.size)
			offset = 0;

		if (offset < f.size) {
			if (remaining <= 0)
				continue;

			let want = f.size - offset;

			if (want > remaining)
				want = remaining;

			const content = read_detail_new(f.path, offset, want, f.size);

			if (content == null) {
				read_fail++;
				continue;
			}

			const consumed = parse_detail_content(content, state, changes);

			remaining -= length(content);
			bytes_read += consumed;

			if (consumed > 0)
				offset += consumed;

			state.files[f.path] = { offset };
			changes.files[f.path] = { offset };
		}
		else if (entry == null) {
			state.files[f.path] = { offset: f.size };
			changes.files[f.path] = { offset: f.size };
		}
	}

	const present = {};

	for (let f in files)
		present[f.path] = true;

	for (let p in state.files) {
		if (!present[p])
			push(changes.deleted_files, p);
	}

	if (length(changes.deleted_files) > 0) {
		const removed = {};

		for (let p in changes.deleted_files)
			removed[p] = true;

		const kept = {};

		for (let p in state.files)
			if (!removed[p])
				kept[p] = state.files[p];

		state.files = kept;
	}

	const cutoff = history_cutoff(settings.history_days);
	const pruned = (cutoff != '') ? prune_state(state, cutoff) : false;

	if (changes_pending(changes)) {
		const ev = make_journal_event(state, changes);

		if (!append_journal(settings.journal_path, ev))
			die(`Unable to append accounting journal: ${settings.journal_path}`);

		state.seq = ev.seq;
	}

	if (settings.delete_detail) {
		const deleted_paths = [];

		for (let f in files) {
			if (f.path == active_path)
				continue;

			const entry = state.files[f.path];

			if (entry == null || to_uint(entry.offset ?? 0) < f.size)
				continue;

			try {
				unlink(f.path);
			}
			catch (e) {
			}

			if (!access(f.path)) {
				push(deleted_paths, f.path);
				deleted++;
			}
		}

		if (length(deleted_paths) > 0) {
			const ev = { seq: to_uint(state.seq ?? 0) + 1, deleted_files: deleted_paths };

			if (!append_journal(settings.journal_path, ev))
				die(`Unable to append accounting journal: ${settings.journal_path}`);

			state.seq = ev.seq;

			const removed = {};

			for (let p in deleted_paths)
				removed[p] = true;

			const kept = {};

			for (let p in state.files)
				if (!removed[p])
					kept[p] = state.files[p];

			state.files = kept;
		}
	}

	const jst = stat(settings.journal_path);

	if (pruned || (jst != null && (jst.size ?? 0) >= JOURNAL_MAX_BYTES)) {
		if (!compact_state(settings, state))
			die(`Unable to save accounting state: ${settings.state_path}`);
	}

	const remaining_files = [];

	for (let f in files)
		if (access(f.path))
			push(remaining_files, f);

	let processed = 0;
	let pending_count = 0;

	for (let f in remaining_files) {
		const entry = state.files[f.path];
		const offset = to_uint(entry?.offset ?? 0);

		if (offset >= f.size)
			processed++;
		else
			pending_count++;
	}

	let online = [];
	const user_map = {};

	for (let key in state.sessions) {
		const s = state.sessions[key];
		const actual_user = s.user ?? '';
		const user = (actual_user != '') ? actual_user : '(unknown user)';
		const user_key = 'u:' + user;
		let agg = user_map[user_key];

		if (agg == null) {
			agg = {
				user,
				sessions: 0,
				active_sessions: 0,
				input_octets: 0,
				output_octets: 0,
				session_time: 0,
				days: day_list(state.days[actual_user] ?? {})
			};
			user_map[user_key] = agg;
		}

		agg.sessions++;
		agg.input_octets += to_uint(s.input ?? 0);
		agg.output_octets += to_uint(s.output ?? 0);
		agg.session_time += to_uint(s.session_time ?? 0);

		if (s.active) {
			agg.active_sessions++;
			push(online, {
				user,
				nas: s.nas ?? '',
				nas_id: s.nas_id ?? '',
				mac: s.mac ?? '',
				ip: s.ip ?? '',
				session_id: s.session_id ?? '',
				started_at: s.started_at,
				last_update: s.last_update ?? '',
				session_time: to_uint(s.session_time ?? 0),
				input_octets: to_uint(s.input ?? 0),
				output_octets: to_uint(s.output ?? 0)
			});
		}
	}

	let users = [];

	for (let key in user_map)
		push(users, user_map[key]);

	const by_user = (a, b) => {
		const ua = lc(a.user ?? '');
		const ub = lc(b.user ?? '');

		if (ua < ub)
			return -1;

		if (ua > ub)
			return 1;

		return 0;
	};

	online = sort(online, by_user);
	users = sort(users, by_user);

	const mac_days = {};

	for (let mac in state.mac_days)
		mac_days[mac] = day_list(state.mac_days[mac]);

	return {
		ok: true,
		dir,
		state_dir: settings.state_dir,
		state_file: settings.state_path,
		journal_file: settings.journal_path,
		history_days: settings.history_days,
		cleanup: settings.delete_detail,
		files: {
			total: length(remaining_files),
			read: processed,
			pending: pending_count,
			failed: read_fail,
			bytes: bytes_read,
			deleted,
			truncated: pending_count > 0
		},
		truncated: pending_count > 0,
		online,
		users,
		mac_days
	};
}

function get_sessions() {
	const settings = session_settings();

	if (!ensure_dir(settings.state_dir))
		die(`Unable to create accounting directory: ${settings.state_dir}`);

	const lock = acquire_session_lock(settings.state_dir);

	if (lock == null)
		die('Accounting update is currently in progress; retry shortly');

	let result;

	try {
		result = get_sessions_locked(settings);
	}
	catch (e) {
		rmdir(lock);
		die(error_message(e));
	}

	rmdir(lock);

	return result;
}

function clear_sessions_locked(settings) {
	const listing = list_detail_files();
	const state = new_session_state();

	for (let f in listing.files)
		state.files[f.path] = { offset: f.size };

	if (!ensure_dir(settings.state_dir))
		die(`Unable to create accounting directory: ${settings.state_dir}`);

	if (!compact_state(settings, state))
		die(`Unable to save accounting state: ${settings.state_path}`);

	return {
		ok: true,
		dir: listing.dir,
		state_dir: settings.state_dir,
		state_file: settings.state_path,
		journal_file: settings.journal_path,
		history_days: settings.history_days,
		files: { total: length(listing.files) },
		online: [],
		users: [],
		mac_days: {}
	};
}

function clear_sessions() {
	const settings = session_settings();

	if (!ensure_dir(settings.state_dir))
		die(`Unable to create accounting directory: ${settings.state_dir}`);

	const lock = acquire_session_lock(settings.state_dir);

	if (lock == null)
		die('Accounting update is currently in progress; retry shortly');

	let result;

	try {
		result = clear_sessions_locked(settings);
	}
	catch (e) {
		rmdir(lock);
		die(error_message(e));
	}

	rmdir(lock);

	return result;
}

function call_log() {
	try {
		return get_log();
	}
	catch (e) {
		return failure(e);
	}
}

function call_sessions() {
	try {
		return get_sessions();
	}
	catch (e) {
		return failure(e);
	}
}

function call_sessions_clear() {
	try {
		return clear_sessions();
	}
	catch (e) {
		return failure(e);
	}
}

function call_status() {
	try {
		return get_status();
	}
	catch (e) {
		return failure(e);
	}
}

function call_check() {
	try {
		return config_check();
	}
	catch (e) {
		return failure(e);
	}
}

function call_apply() {
	try {
		return apply_config();
	}
	catch (e) {
		return failure(e);
	}
}

function call_service(request) {
	try {
		return service_action(request?.args?.action);
	}
	catch (e) {
		return failure(e);
	}
}

const methods = {
	status: {
		call: call_status
	},
	check: {
		call: call_check
	},
	apply: {
		call: call_apply
	},
	service: {
		args: { action: 'action' },
		call: call_service
	},
	cert_status: {
		call: call_cert_status
	},
	cert_ca: {
		call: call_cert_ca
	},
	cert_apply: {
		args: {
			ca_pem: 'ca_pem',
			cert_pem: 'cert_pem',
			key_pem: 'key_pem',
			key_password: 'key_password'
		},
		call: call_cert_apply
	},
	log: {
		call: call_log
	},
	sessions: {
		call: call_sessions
	},
	sessions_clear: {
		call: call_sessions_clear
	}
};

return { 'luci.freeradius3': methods };
