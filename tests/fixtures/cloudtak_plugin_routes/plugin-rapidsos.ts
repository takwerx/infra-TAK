// Test fixture (ops #1523). Route definitions of server/plugin-rapidsos.ts from takwerx/cloudtak-rapidsos-plugin at claude/issue-2668 (PR 6).
// Handler bodies removed; route options and security helpers are as published.
function routeSecurity(): { security?: Array<Record<string, Array<string>>> } {
    const auth: any = Auth;
    return typeof auth.security === 'function' ? { security: auth.security({}) } : {};
}

function openRouteSecurity(authModule: { securityHandlers?: unknown }): { security?: Array<Record<string, Array<string>>> } {
    return typeof authModule.securityHandlers === 'function' ? { security: [{ anonymousAuth: [] }] } : {};
}

export default async function router(schema: Schema, config: ConfigStateless) {
    await schema.get('/rapidsos/status', {
        name: 'RapidSOS Status',
        group: 'RapidSOS',
        ...routeSecurity(),
        description: 'Report how the RapidSOS LEI integration is configured, so the panel can say so plainly instead of failing per-lookup, and so the browser never has to guess the channels or the marker',
        res: Type.Object({
            configured: Type.Boolean(),
            simulated: Type.Boolean(),
            is_admin: Type.Boolean(),
            environment: Type.String(),
            channels: Type.Array(ChannelSchema),
            marker_type: Type.String(),
            marker_color: Type.String(),
            marker_icon: Type.Union([Type.String(), Type.Null()]),
            priority: Type.String(),
            can_track: Type.Boolean(),
            retention_hours: Type.Integer(),
        }),
    }, async (req, res) => { /* handler removed */ });

    await schema.get('/rapidsos/admin/config', {
        name: 'RapidSOS Admin Config',
        group: 'RapidSOS',
        ...routeSecurity(),
        description: 'Admin only - current RapidSOS keys (secret redacted), environment and TAK channels',
        res: AdminConfigResponse,
    }, async (req, res) => { /* handler removed */ });

    await schema.put('/rapidsos/admin/config', {
        name: 'Update RapidSOS Admin Config',
        group: 'RapidSOS',
        ...routeSecurity(),
        description: 'Admin only - set RapidSOS keys, environment and the TAK channels caller markers are shared to',
        body: Type.Object({
            environment: Type.Optional(Type.Union([Type.Literal('sandbox'), Type.Literal('production')])),
            client_id: Type.Optional(Type.String({ maxLength: 256 })),
            // Omit to keep the stored secret, empty string to clear it.
            client_secret: Type.Optional(Type.String({ maxLength: 256 })),
            channels: Type.Optional(Type.Array(ChannelSchema)),
            retention_hours: Type.Optional(Type.Integer({ minimum: 1, maximum: 720 })),
            audit_days: Type.Optional(Type.Integer({ minimum: 1, maximum: 3650 })),
            dispatch_channel: Type.Optional(Type.Union([ChannelSchema, Type.Null()])),
            include_pasted: Type.Optional(Type.Boolean()),
        }),
        res: AdminConfigResponse,
    }, async (req, res) => { /* handler removed */ });

    await schema.post('/rapidsos/admin/test', {
        name: 'Test RapidSOS Credentials',
        group: 'RapidSOS',
        ...routeSecurity(),
        description: 'Admin only - get a fresh RapidSOS token, and optionally look up a phone number. Fields omitted fall back to the stored config, so unsaved keys can be tested before saving.',
        body: Type.Object({
            environment: Type.Optional(Type.Union([Type.Literal('sandbox'), Type.Literal('production')])),
            client_id: Type.Optional(Type.String({ maxLength: 256 })),
            client_secret: Type.Optional(Type.String({ maxLength: 256 })),
            phone: Type.Optional(Type.String({ maxLength: 20 })),
        }),
        res: Type.Object({
            token: Type.Boolean(),
            lookup: Type.Union([Type.Null(), Type.Object({
                found: Type.Boolean(),
                lat: Type.Union([Type.Number(), Type.Null()]),
                lon: Type.Union([Type.Number(), Type.Null()]),
                message: Type.String(),
            })]),
        }),
    }, async (req, res) => { /* handler removed */ });

    await schema.get('/rapidsos/admin/audit', {
        name: 'RapidSOS Audit Log',
        group: 'RapidSOS',
        ...routeSecurity(),
        description: 'Admin only - who tracked, stopped, deleted or looked up which caller, newest first',
        query: Type.Object({
            limit: Type.Integer({ default: 500, minimum: 1, maximum: 5000 }),
            // The export holds phone numbers, so taking one is itself audited.
            export: Type.Boolean({ default: false }),
        }),
        res: Type.Object({ items: Type.Array(Type.Object({
            time: Type.String(),
            action: Type.String(),
            user: Type.String(),
            phone: Type.Union([Type.String(), Type.Null()]),
            event: Type.Union([Type.String(), Type.Null()]),
            detail: Type.Union([Type.String(), Type.Null()]),
        })) }),
    }, async (req, res) => { /* handler removed */ });

    await schema.get('/rapidsos/track', {
        name: 'List Tracked Callers',
        group: 'RapidSOS',
        ...routeSecurity(),
        description: 'Callers the server is currently polling RapidSOS for',
        res: Type.Object({
            items: Type.Array(TrackedSchema),
            stopped: Type.Array(Type.Object({
                event: Type.String(),
                phone: Type.String(),
                username: Type.Union([Type.String(), Type.Null()]),
                ended: Type.String(),
            })),
            orphans: Type.Array(Type.Object({
                event: Type.String(),
                phone: Type.String(),
                name: Type.String(),
                username: Type.Union([Type.String(), Type.Null()]),
                updated: Type.String(),
                lat: Type.Union([Type.Number(), Type.Null()]),
                lon: Type.Union([Type.Number(), Type.Null()]),
            })),
        }),
    }, async (req, res) => { /* handler removed */ });

    await schema.post('/rapidsos/track', {
        name: 'Track Caller',
        group: 'RapidSOS',
        ...routeSecurity(),
        description: 'Start server-side tracking: look the caller up, create the Core Event, and keep moving it every 10 seconds until stopped',
        body: Type.Object({
            phone: Type.String({ minLength: 7, maxLength: 20 }),
            notes: Type.Optional(Type.String({ maxLength: 8000, description: "Text pasted from UNITE's Copy All, added to the remarks" })),
        }),
        res: TrackedSchema,
    }, async (req, res) => { /* handler removed */ });

    await schema.delete('/rapidsos/track/:event', {
        name: 'Stop Tracking Caller',
        group: 'RapidSOS',
        ...routeSecurity(),
        description: 'Stop tracking. Default ends the Event (marker ages out, row kept); purge=true deletes it and its stored caller data',
        params: Type.Object({ event: Type.String({ format: 'uuid' }) }),
        query: Type.Object({ purge: Type.Boolean({ default: false }) }),
        res: StandardResponse,
    }, async (req, res) => { /* handler removed */ });

    await schema.post('/rapidsos/track/:event/resume', {
        name: 'Resume Tracking Caller',
        group: 'RapidSOS',
        ...routeSecurity(),
        description: 'Take over an active RapidSOS caller Event the server is not polling, and resume server-side tracking',
        params: Type.Object({ event: Type.String({ format: 'uuid' }) }),
        res: TrackedSchema,
    }, async (req, res) => { /* handler removed */ });

    await schema.get('/rapidsos/call/:phone', {
        name: 'Call Caller',
        group: 'RapidSOS',
        ...openRouteSecurity(AuthModule),
        description: 'Fallback for CloudTAK older than v13.114.2, which allows only http(s) marker links: redirects to tel: so the link opens the phone dialer. Newer CloudTAK gets a direct tel: link and never calls this. Unauthenticated on purpose: ATAK opens it in a plain browser, and it only echoes the number back.',
        params: Type.Object({ phone: Type.String({ pattern: '^\\d{10}$' }) }),
    }, async (req, res) => { /* handler removed */ });

}
