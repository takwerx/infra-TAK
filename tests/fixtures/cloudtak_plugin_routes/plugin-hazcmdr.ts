// Test fixture (ops #1523). Route definitions of server/plugin-hazcmdr.ts from takwerx/cloudtak-hazcmdr-plugin at claude/issue-2668 (PR 4).
// Handler bodies removed; route options and security helpers are as published.
function byeRouteOptions(authModule: { securityHandlers?: unknown }): { security?: Array<Record<string, string[]>> } {
    return typeof authModule.securityHandlers === 'function' ? { security: [{ anonymousAuth: [] }] } : {};
}

function routeSecurity(): { security?: Array<Record<string, string[]>> } {
    const auth: any = Auth;
    return typeof auth.security === 'function' ? { security: auth.security({}) } : {};
}

export default async function router(schema: Schema, config: ConfigStateless) {
    await schema.get('/hazcmdr/status', {
        name: 'HAZCMDR Status',
        group: 'Hazcmdr',
        ...routeSecurity(),
        description: 'Says that the HAZCMDR server half is installed, and which device UID prefix the caller sends as.',
        res: Type.Object({
            installed: Type.Boolean(),
            ready: Type.Boolean(),
            uid: Type.String(),
        }),
    }, async (req, res) => { /* handler removed */ });

    await schema.post('/hazcmdr/send', {
        name: 'HAZCMDR Send',
        group: 'Hazcmdr',
        ...routeSecurity(),
        description: 'Send HZS1 team messages on the calling user\'s own TAK connection, to the devices subscribed to the incident\'s DataSync feed.',
        body: Type.Object({
            bodies: Type.Array(Type.String(), { minItems: 1, maxItems: MAX_BODIES }),
        }),
        res: Type.Object({
            sent: Type.Integer(),
        }),
    }, async (req, res) => { /* handler removed */ });

    // on 14 the route opts out of that gate (byeRouteOptions) and the token
    // check below is the only one: it runs before anything else, and a bad,
    // missing or non-user token ends in 401 with nothing sent.
    await schema.post('/hazcmdr/bye', {
        name: 'HAZCMDR Bye',
        group: 'Hazcmdr',
        description: 'Send HZS1 BYE messages as a page closes (navigator.sendBeacon). The login token is in the body.',
        ...byeRouteOptions(AuthModule),
        body: Type.Object({
            token: Type.String({ maxLength: 4096 }),
            bodies: Type.Array(Type.String(), { minItems: 1, maxItems: 4 }),
        }),
        res: Type.Object({
            sent: Type.Integer(),
        }),
    }, async (req, res) => { /* handler removed */ });

    // already got it: a device without ATAK's Data Sync plugin (a server-side
    // subscription) never hears of the removal, and keeps the item until it
    // goes stale (30 days). This route sends each one a withdrawal.
    await schema.post('/hazcmdr/withdraw', {
        name: 'HAZCMDR Withdraw',
        group: 'Hazcmdr',
        ...routeSecurity(),
        description: 'Withdraw this incident\'s retired map items (t-x-d-d with __forcedelete) from the devices subscribed to the incident\'s DataSync feed.',
        body: Type.Object({
            incident: Type.String({ minLength: 1, maxLength: 64 }),
            uids: Type.Array(Type.String({ maxLength: 256 }), { minItems: 1, maxItems: 200 }),
        }),
        res: Type.Object({
            sent: Type.Integer(),
        }),
    }, async (req, res) => { /* handler removed */ });

    await schema.get('/hazcmdr/events', {
        name: 'HAZCMDR Events',
        group: 'Hazcmdr',
        ...routeSecurity(),
        description: 'The events and incidents whose DataSync feed the TAK Server shows the caller, newest first. fresh=1 asks the TAK Server again now.',
        query: Type.Object({
            fresh: Type.Optional(Type.String()),
        }),
        res: Type.Object({
            events: Type.Array(EventOut),
        }),
    }, async (req, res) => { /* handler removed */ });

    await schema.post('/hazcmdr/events', {
        name: 'HAZCMDR New Event',
        group: 'Hazcmdr',
        ...routeSecurity(),
        description: 'Make an incident (kind "incident", with its first and only incident) or a planned event (kind "planned"), tied to a DataSync feed the caller can see.',
        body: Type.Object({
            kind: Type.Union([Type.Literal('incident'), Type.Literal('planned')]),
            name: Type.String({ minLength: 1, maxLength: 120 }),
            prefix: Type.Optional(Type.String({ maxLength: 12 })),
            feed_guid: Type.String({ minLength: 8, maxLength: 64 }),
            feed_name: Type.String({ minLength: 1, maxLength: 200 }),
            channel: Type.Optional(Type.String({ maxLength: 200 })),
            incident: Type.Optional(NewIncidentBody),
        }),
        res: EventOut,
    }, async (req, res) => { /* handler removed */ });

    await schema.patch('/hazcmdr/events/:eventid', {
        name: 'HAZCMDR Change Event',
        group: 'Hazcmdr',
        ...routeSecurity(),
        description: 'Rename an event, or archive it and make it active again.',
        params: Type.Object({ eventid: Type.String() }),
        body: Type.Object({
            name: Type.Optional(Type.String({ minLength: 1, maxLength: 120 })),
            status: Type.Optional(Type.Union([Type.Literal('active'), Type.Literal('archived')])),
        }),
        res: EventOut,
    }, async (req, res) => { /* handler removed */ });

    await schema.delete('/hazcmdr/events/:eventid', {
        name: 'HAZCMDR Delete Event',
        group: 'Hazcmdr',
        ...routeSecurity(),
        description: 'Delete an event with its incidents and their records. Only who made it may. The DataSync feed and what is in it stay on the TAK Server.',
        params: Type.Object({ eventid: Type.String() }),
        res: Type.Object({
            status: Type.Integer(),
            message: Type.String(),
        }),
    }, async (req, res) => { /* handler removed */ });

    await schema.post('/hazcmdr/events/:eventid/incidents', {
        name: 'HAZCMDR New Incident In Event',
        group: 'Hazcmdr',
        ...routeSecurity(),
        description: 'Start an incident in a planned event. With no number it gets the next PREFIX-NNN.',
        params: Type.Object({ eventid: Type.String() }),
        body: NewIncidentBody,
        res: IncidentOut,
    }, async (req, res) => { /* handler removed */ });

    await schema.patch('/hazcmdr/incidents/:incidentid', {
        name: 'HAZCMDR Change Incident',
        group: 'Hazcmdr',
        ...routeSecurity(),
        description: 'Change an incident\'s name, number or Incident Commander, or close and reopen it.',
        params: Type.Object({ incidentid: Type.String() }),
        body: Type.Object({
            name: Type.Optional(Type.String({ minLength: 1, maxLength: 120 })),
            number: Type.Optional(Type.String({ maxLength: 60 })),
            commander: Type.Optional(Type.String({ maxLength: 120 })),
            status: Type.Optional(Type.Union([Type.Literal('active'), Type.Literal('closed')])),
        }),
        res: IncidentOut,
    }, async (req, res) => { /* handler removed */ });

    await schema.get('/hazcmdr/incidents/:incidentid', {
        name: 'HAZCMDR Incident',
        group: 'Hazcmdr',
        ...routeSecurity(),
        description: 'One incident, its event, and every record kept for it.',
        params: Type.Object({ incidentid: Type.String() }),
        res: Type.Object({
            incident: IncidentOut,
            event: EventOut,
            records: Type.Array(RecordSchema),
        }),
    }, async (req, res) => { /* handler removed */ });

    await schema.put('/hazcmdr/incidents/:incidentid/records', {
        name: 'HAZCMDR Keep Records',
        group: 'Hazcmdr',
        ...routeSecurity(),
        description: 'Merge records into the incident\'s kept copy (the later version wins, as in HZS1).',
        params: Type.Object({ incidentid: Type.String() }),
        body: Type.Object({
            records: Type.Array(RecordSchema, { maxItems: MAX_RECORDS_PER_SAVE }),
        }),
        res: Type.Object({
            kept: Type.Integer(),
        }),
    }, async (req, res) => { /* handler removed */ });

    await schema.post('/hazcmdr/impact', {
        name: 'HAZCMDR Impact Lookup',
        group: 'Hazcmdr',
        ...routeSecurity(),
        description: 'Forward one population (US Census TIGERweb) or facility (OpenStreetMap Overpass) query for the zones\' bounding box. No other request passes.',
        body: Type.Object({
            url: Type.String({ maxLength: MAX_IMPACT_URL }),
            form: Type.Optional(Type.String({ maxLength: MAX_IMPACT_FORM })),
        }),
        res: Type.Object({
            status: Type.Integer(),
            body: Type.String(),
        }),
    }, async (req, res) => { /* handler removed */ });

}
