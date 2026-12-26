// Test fixture (ops #1523). Route definitions of server/plugin-crosstak.ts from takwerx/cloudtak-crosstak-plugin at claude/issue-2668 (PR 15).
// Handler bodies removed; route options and security helpers are as published.
function routeSecurity(): { security?: Array<Record<string, Array<string>>> } {
    const auth: any = Auth;
    return typeof auth.security === 'function' ? { security: auth.security({}) } : {};
}

export default async function router(schema: Schema, config: ConfigStateless) {
    await schema.get('/crosstak/health', {
        name: 'CrossTAK Health',
        group: 'CrossTAK',
        ...routeSecurity(),
        description: 'Confirms the CrossTAK server route is installed and loaded',
        res: Type.Object({
            version: Type.String(),
            ready: Type.Boolean(),
            servers: Type.Integer({ description: 'Your own linked servers' }),
            online: Type.Boolean({ description: 'Whether CrossTAK sees you on the map (your links stream only then)' }),
        }),
    }, async (req, res) => { /* handler removed */ });

    await schema.get('/crosstak/server', {
        name: 'List Linked Servers',
        group: 'CrossTAK',
        ...routeSecurity(),
        description: 'List your own linked TAK Servers with live stream status. Never returns certificate bodies.',
        res: Type.Object({
            total: Type.Integer(),
            items: Type.Array(PublicServer),
        }),
    }, async (req, res) => { /* handler removed */ });

    await schema.post('/crosstak/link', {
        name: 'Link a TAK Server',
        group: 'CrossTAK',
        ...routeSecurity(),
        description: 'Link a TAK Server by address with your own username/password on it. Enrolls over 8446 (verified against a public CA, or the given CA), pins the CA the server returns for 8089/8443, and stores the certificate issued to you. The link is yours only. The password is used once and never stored.',
        body: Type.Object({
            host: Type.String({ description: 'e.g. takserver.agency.org' }),
            username: Type.String({ minLength: 1 }),
            password: Type.String({ minLength: 1 }),
            name: Type.Optional(Type.String({ minLength: 1, maxLength: 80 })),
            expected_name: Type.Optional(Type.Union([Type.String(), Type.Null()])),
            ca: Type.Optional(Type.Union([Type.String(), Type.Null()])),
        }),
        res: PublicServer,
    }, async (req, res) => { /* handler removed */ });

    await schema.post('/crosstak/server', {
        name: 'Create Linked Server',
        group: 'CrossTAK',
        ...routeSecurity(),
        description: 'Register your own linked TAK Server from PEMs. The CA is required and is pinned on that server\'s sockets only. cert/key are optional here; enroll later instead.',
        body: Type.Object({
            name: Type.String({ minLength: 1, maxLength: 80 }),
            url: Type.String({ description: 'ssl://host:8089' }),
            api: Type.Optional(Type.Union([Type.String(), Type.Null()])),
            webtak: Type.Optional(Type.Union([Type.String(), Type.Null()])),
            expected_name: Type.Optional(Type.Union([Type.String(), Type.Null()])),
            ca: Type.String(),
            cert: Type.Optional(Type.String()),
            key: Type.Optional(Type.String()),
            enabled: Type.Optional(Type.Boolean()),
        }),
        res: PublicServer,
    }, async (req, res) => { /* handler removed */ });

    await schema.get('/crosstak/server/:id', {
        name: 'Get Linked Server',
        group: 'CrossTAK',
        ...routeSecurity(),
        description: 'One linked TAK Server with live stream status',
        params: Type.Object({ id: Type.Integer() }),
        res: PublicServer,
    }, async (req, res) => { /* handler removed */ });

    await schema.patch('/crosstak/server/:id', {
        name: 'Update Linked Server',
        group: 'CrossTAK',
        ...routeSecurity(),
        description: 'Update one of your linked TAK Servers. Changing url, ca, expected_name or cert/key restarts its stream.',
        params: Type.Object({ id: Type.Integer() }),
        body: Type.Object({
            name: Type.Optional(Type.String({ minLength: 1, maxLength: 80 })),
            url: Type.Optional(Type.String()),
            api: Type.Optional(Type.Union([Type.String(), Type.Null()])),
            webtak: Type.Optional(Type.Union([Type.String(), Type.Null()])),
            expected_name: Type.Optional(Type.Union([Type.String(), Type.Null()])),
            ca: Type.Optional(Type.String()),
            cert: Type.Optional(Type.String()),
            key: Type.Optional(Type.String()),
            enabled: Type.Optional(Type.Boolean()),
        }),
        res: PublicServer,
    }, async (req, res) => { /* handler removed */ });

    await schema.delete('/crosstak/server/:id', {
        name: 'Delete Linked Server',
        group: 'CrossTAK',
        ...routeSecurity(),
        description: 'Close the stream and delete one of your linked TAK Servers, with its stored certificate',
        params: Type.Object({ id: Type.Integer() }),
        res: Type.Object({ status: Type.Integer(), message: Type.String() }),
    }, async (req, res) => { /* handler removed */ });

    await schema.post('/crosstak/server/:id/enroll', {
        name: 'Enroll on Linked Server',
        group: 'CrossTAK',
        ...routeSecurity(),
        description: 'Replace your client certificate on one of your linked servers by enrolling with your username/password there. The password is used once and never stored.',
        params: Type.Object({ id: Type.Integer() }),
        body: Type.Object({
            username: Type.String({ minLength: 1 }),
            password: Type.String({ minLength: 1 }),
        }),
        res: PublicServer,
    }, async (req, res) => { /* handler removed */ });

    await schema.get('/crosstak/server/:id/channel', {
        name: 'List Linked Channels',
        group: 'CrossTAK',
        ...routeSecurity(),
        description: 'Channels (TAK Server groups) your identity belongs to on one of your linked servers, with which are active',
        params: Type.Object({ id: Type.Integer() }),
        res: ChannelList,
    }, async (req, res) => { /* handler removed */ });

    await schema.put('/crosstak/server/:id/channel', {
        name: 'Set Linked Channels',
        group: 'CrossTAK',
        ...routeSecurity(),
        description: 'Choose which of your channels are active on one of your linked servers. Affects only you.',
        params: Type.Object({ id: Type.Integer() }),
        body: Type.Object({
            active: Type.Array(Type.String(), { minItems: 1 }),
        }),
        res: ChannelList,
    }, async (req, res) => { /* handler removed */ });

    await schema.get('/crosstak/server/:id/contact', {
        name: 'List Linked Contacts',
        group: 'CrossTAK',
        ...routeSecurity(),
        description: 'People on one of your linked servers (its contact list, as your certificate sees it). Yours is marked self once your position has reached that server.',
        params: Type.Object({ id: Type.Integer() }),
        res: ContactList,
    }, async (req, res) => { /* handler removed */ });

    await schema.get('/crosstak/server/:id/mission', {
        name: 'List Linked Feeds',
        group: 'CrossTAK',
        ...routeSecurity(),
        description: 'Data Sync feeds (missions) on one of your linked servers that your account can see, and which you have joined.',
        params: Type.Object({ id: Type.Integer() }),
        res: Type.Object({ items: Type.Array(MissionItem) }),
    }, async (req, res) => { /* handler removed */ });

    await schema.put('/crosstak/server/:id/mission/:name', {
        name: 'Join Linked Feed',
        group: 'CrossTAK',
        ...routeSecurity(),
        description: 'Subscribe to a Data Sync feed on one of your linked servers, as you, and load its contents onto your map. Changes follow live while you are online.',
        params: Type.Object({ id: Type.Integer(), name: Type.String({ minLength: 1, maxLength: 512 }) }),
        res: Type.Object({ status: Type.Integer(), message: Type.String(), items: Type.Integer() }),
    }, async (req, res) => { /* handler removed */ });

    await schema.get('/crosstak/server/:id/mission/:name', {
        name: 'List Linked Feed Items',
        group: 'CrossTAK',
        ...routeSecurity(),
        description: 'The current items of a Data Sync feed you have joined on one of your linked servers (id as it appears on your map, callsign, type, position).',
        params: Type.Object({ id: Type.Integer(), name: Type.String({ minLength: 1, maxLength: 512 }) }),
        res: Type.Object({
            items: Type.Array(Type.Object({
                id: Type.String(),
                callsign: Type.String(),
                type: Type.String(),
                center: Type.Union([Type.Array(Type.Number()), Type.Null()]),
            })),
        }),
    }, async (req, res) => { /* handler removed */ });

    await schema.delete('/crosstak/server/:id/mission/:name', {
        name: 'Leave Linked Feed',
        group: 'CrossTAK',
        ...routeSecurity(),
        description: 'Unsubscribe from a Data Sync feed on one of your linked servers. Its items leave your map (the pane removes them).',
        params: Type.Object({ id: Type.Integer(), name: Type.String({ minLength: 1, maxLength: 512 }) }),
        res: Type.Object({ status: Type.Integer(), message: Type.String() }),
    }, async (req, res) => { /* handler removed */ });

    await schema.get('/crosstak/status', {
        name: 'Linked Stream Status',
        group: 'CrossTAK',
        ...routeSecurity(),
        description: 'Live status of your own linked streams',
        res: Type.Object({
            online: Type.Boolean({ description: 'Whether CrossTAK sees you on the map (your links stream only then)' }),
            items: Type.Array(Type.Object({
                id: Type.Integer(),
                name: Type.String(),
                enabled: Type.Boolean(),
                connected: Type.Boolean(),
                verified: Type.Boolean(),
                since: Type.Union([Type.String(), Type.Null()]),
                last_cot: Type.Union([Type.String(), Type.Null()]),
                cots: Type.Integer(),
                error: Type.Union([Type.String(), Type.Null()]),
                rejected: Type.Boolean(),
            })),
        }),
    }, async (req, res) => { /* handler removed */ });

    await schema.post('/crosstak/self', {
        name: 'Report Own Position to Linked Servers',
        group: 'CrossTAK',
        ...routeSecurity(),
        description: 'Send your own position (as your TAK team-member PLI, uid ANDROID-CloudTAK-<username>) on every one of your connected links, so the people on those servers see you. At most one per ~10 s; extra calls are accepted and ignored.',
        body: Type.Object({
            longitude: Type.Number({ minimum: -180, maximum: 180 }),
            latitude: Type.Number({ minimum: -90, maximum: 90 }),
            altitude: Type.Optional(Type.Union([Type.Number(), Type.Null()])),
            accuracy: Type.Optional(Type.Union([Type.Number(), Type.Null()])),
            speed: Type.Optional(Type.Union([Type.Number(), Type.Null()])),
            bearing: Type.Optional(Type.Union([Type.Number(), Type.Null()])),
        }),
        res: Type.Object({ status: Type.Integer(), message: Type.String(), sent: Type.Integer() }),
    }, async (req, res) => { /* handler removed */ });

    await schema.post('/crosstak/send', {
        name: 'Send to Linked Server',
        group: 'CrossTAK',
        ...routeSecurity(),
        description: 'Send one GeoJSON feature to people on one of your linked TAK Servers, as you: to chosen people (uids), to every member of a team, or into a Data Sync feed (mission). There is no broadcast. Never writes to the home server.',
        body: Type.Object({
            server_id: Type.Integer(),
            feature: Type.Any(),
            to: Type.Object({
                uids: Type.Optional(Type.Array(Type.String({ minLength: 1 }), { maxItems: 200 })),
                team: Type.Optional(Type.String({ minLength: 1 })),
                mission: Type.Optional(Type.String({ minLength: 1 })),
            }),
        }),
        res: Type.Object({ status: Type.Integer(), message: Type.String(), uid: Type.String() }),
    }, async (req, res) => { /* handler removed */ });

}
