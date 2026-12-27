// ops #2674. Run INSIDE the built CloudTAK image (the workflow mounts this file and runs it with `node`).
//
// A green `docker build` does not show that the API starts. ops #2668: a plugin route without `security`
// built fine, then the API stopped at start-up with "must declare security when securityHandlers are set",
// and the container restarted in a loop. That error comes from CloudTAK's own route loader, so this file
// runs the same loader (`buildApi`, the function the server calls at start-up) on the built code, with a
// stand-in config: no Postgres, no TAK Server, no network. Every route file in dist/stateless/routes is
// loaded, so the routes the plugins ship are loaded too.
//
// Not covered: anything that needs a real database or TAK Server (migrations, the first login, a request
// that is answered). It answers one question: does the route table load?
//
// Usage: node route_load_check.mjs [--canary]
//   --canary  adds a route with no `security` first. The load must FAIL with the "must declare security"
//             error; exit 0 only when it does. This proves the check can still see the 2668 fault.
import fs from 'node:fs';
import path from 'node:path';
import { pathToFileURL } from 'node:url';

const API = process.env.CT_API_DIR || '/home/etl/api';
const canary = process.argv.includes('--canary');

// A config that answers every property with itself, so route files that build their controllers at load time
// (`new SomeControl(config)`) do not stop the load. Anything the route does with the config when a request
// arrives never runs here.
function stub() {
    const fn = function () {};
    return new Proxy(fn, {
        get(_t, key) {
            if (key === 'then') return undefined; // not a promise
            if (key === Symbol.toPrimitive) return () => '';
            if (key === 'silent') return true;
            return stub();
        },
        apply() { return stub(); },
        construct() { return stub(); },
    });
}

const routes = path.join(API, 'dist', 'stateless', 'routes');
if (!fs.existsSync(routes)) {
    console.log(`FAIL  ${routes} does not exist: this image has no built API routes to load`);
    process.exit(1);
}
const files = fs.readdirSync(routes).filter(f => f.endsWith('.js'));

if (canary) {
    fs.writeFileSync(path.join(routes, 'zz-canary-no-security.js'),
        "export default async function router(schema) {\n" +
        "    await schema.get('/zz-canary-no-security', { name: 'Canary', group: 'Canary', description: 'no security on purpose' },\n" +
        "        async (req, res) => { res.json({}); });\n" +
        "}\n");
}

let buildApi;
try {
    ({ default: buildApi } = await import(pathToFileURL(path.join(API, 'dist', 'stateless', 'lib', 'server', 'api.js')).href));
} catch (err) {
    console.log(`FAIL  the API code does not even import: ${err && err.message ? err.message : err}`);
    process.exit(1);
}

// buildApi stops at the FIRST route that breaks. To name every route file that breaks (one run, one list), each
// file that failed is moved out of the folder and the load is tried again. The files are only moved inside this
// throw-away container.
const bad = [];
let lastMsg = '';
for (let round = 0; round < 60; round++) {
    try {
        await buildApi(stub());
        lastMsg = '';
        break;
    } catch (err) {
        lastMsg = err && err.message ? err.message : String(err);
        const m = /(?:Get|Post|Put|Patch|Delete|Head|Options):\s*(\S+)/i.exec(lastMsg);
        const route = m ? m[1].replace(/:$/, '') : '';
        // The route is a literal in the compiled file; for a path built at run time (`/plugins/x/${name}`) fall back
        // to its shorter prefixes, but never shorter than two path segments.
        let file;
        // First the whole path as a quoted literal. This also finds a route with one path segment (the canary).
        if (route) {
            file = fs.readdirSync(routes).filter(f => f.endsWith('.js')).find(f => {
                const src = fs.readFileSync(path.join(routes, f), 'utf8');
                return ["'", '"', '`'].some(q => src.includes(q + route + q));
            });
        }
        const segs = route.replace(/\/:[^/]+/g, '').split('/').filter(Boolean);
        for (let n = segs.length; !file && n >= 2; n--) {
            const needle = '/' + segs.slice(0, n).join('/');
            file = fs.readdirSync(routes).filter(f => f.endsWith('.js')).find(f =>
                fs.readFileSync(path.join(routes, f), 'utf8').includes(needle));
        }
        if (!file) {
            bad.push({ file: '(unknown route file)', msg: lastMsg });
            break;
        }
        bad.push({ file, msg: lastMsg });
        fs.mkdirSync(path.join(API, 'moved-routes'), { recursive: true });
        fs.renameSync(path.join(routes, file), path.join(API, 'moved-routes', file));
        lastMsg = 'again';
    }
}

if (canary) {
    const hit = bad.find(b => b.file === 'zz-canary-no-security.js' && /must declare security/i.test(b.msg));
    if (hit) {
        console.log(`Good: the loader refused the route with no security: ${hit.msg}`);
        process.exit(0);
    }
    console.log(`FAIL  canary: the loader did not stop on the canary route with the security error. Saw: ${bad.map(b => `${b.file}: ${b.msg}`).join(' | ') || 'no error'}`);
    process.exit(1);
}

if (bad.length) {
    console.log(`FAIL  the API route table does not load. ${bad.length} route file(s) break it:`);
    for (const b of bad) console.log(`FAIL  ${b.file}: ${b.msg}`);
    process.exit(1);
}
console.log(`ok    the API route table loads (${files.length} route files in dist/stateless/routes)`);
process.exit(0);
