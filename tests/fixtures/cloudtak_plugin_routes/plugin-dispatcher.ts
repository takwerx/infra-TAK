// Test fixture (ops #1523). Route definitions of server/plugin-dispatcher.ts from takwerx/cloudtak-dispatcher-plugin at dev.
// Handler bodies removed; route options and security helpers are as published.
function routeSecurity(): { security?: Array<Record<string, Array<string>>> } {
    const auth: any = Auth;
    return typeof auth.security === 'function' ? { security: auth.security({}) } : {};
}

export default async function router(schema: Schema, config: ConfigStateless) {
    // Not behind the gate: the plugin asks this to decide whether to show its menu item, so it answers
    // for any signed-in user (and says allowed: false rather than refusing).
    await schema.get('/dispatcher/access', {
        name: 'Get Dispatcher Access',
        group: 'Dispatcher',
        ...routeSecurity(),
        description: 'Whether the caller may use the Dispatcher (an admin can limit it to chosen TAK groups)',
        res: Type.Any(),
    }, async (req, res) => { /* handler removed */ });

    await schema.get('/dispatcher/groups', {
        name: 'List TAK Groups For Access',
        group: 'Dispatcher',
        ...routeSecurity(),
        description: 'The TAK groups the calling admin belongs to, to pick from when limiting the Dispatcher',
        res: Type.Any(),
    }, async (req, res) => { /* handler removed */ });

    await schema.get('/dispatcher/settings', {
        name: 'Get Dispatcher Settings',
        group: 'Dispatcher',
        ...routeSecurity(),
        description: 'All shared dispatcher settings as a key/value map',
        res: Type.Any(),
    }, async (req, res) => { /* handler removed */ });

    await schema.put('/dispatcher/settings/:key', {
        name: 'Put Dispatcher Setting',
        group: 'Dispatcher',
        ...routeSecurity(),
        description: 'Upsert one shared dispatcher setting',
        params: Type.Object({ key: Type.String() }),
        body: Type.Object({ value: Type.Any() }),
        res: Type.Any(),
    }, async (req, res) => { /* handler removed */ });

    await schema.get('/dispatcher/events', {
        name: 'List Events',
        group: 'Dispatcher',
        ...routeSecurity(),
        description: 'List dispatcher events visible to the caller (active + archived)',
        query: Type.Object({
            // fresh=1 bypasses the 60s feed-visibility cache — the board's manual
            // refresh uses it so a channel toggle shows immediately.
            fresh: Type.Optional(Type.String()),
        }),
        res: Type.Any(),
    }, async (req, res) => { /* handler removed */ });

    await schema.post('/dispatcher/events', {
        name: 'Create Event',
        group: 'Dispatcher',
        ...routeSecurity(),
        description: 'Create a dispatcher event tied to a DataSync feed, or broadcast to a channel',
        body: Type.Object({
            name: Type.String({ maxLength: EVENT_NAME_MAX }),
            prefix: Type.String({ maxLength: 40 }),
            // 'datasync' (default) needs feed_guid + feed_name; 'broadcast' needs channel.
            delivery: Type.Optional(Type.Union([Type.Literal('datasync'), Type.Literal('broadcast')])),
            feed_guid: Type.Optional(Type.String({ maxLength: FEED_GUID_MAX })),
            feed_name: Type.Optional(Type.String({ maxLength: FEED_NAME_MAX })),
            channel: Type.Optional(Type.String({ maxLength: 200 })),
        }),
        res: Type.Any(),
    }, async (req, res) => { /* handler removed */ });

    await schema.patch('/dispatcher/events/:eventid', {
        name: 'Update Event',
        group: 'Dispatcher',
        ...routeSecurity(),
        description: 'Archive/reactivate an event, or assign its channel',
        params: Type.Object({ eventid: Type.String() }),
        body: Type.Object({
            status: Type.Optional(Type.Union([Type.Literal('active'), Type.Literal('archived')])),
            channel: Type.Optional(Type.String()),
        }),
        res: Type.Any(),
    }, async (req, res) => { /* handler removed */ });

    await schema.delete('/dispatcher/events/:eventid', {
        name: 'Delete Event',
        group: 'Dispatcher',
        ...routeSecurity(),
        description: 'Nuke an event and all its incidents (permanent)',
        params: Type.Object({ eventid: Type.String() }),
        res: Type.Any(),
    }, async (req, res) => { /* handler removed */ });

    await schema.get('/dispatcher/events/:eventid/incidents', {
        name: 'List Incidents',
        group: 'Dispatcher',
        ...routeSecurity(),
        description: 'List incidents in an event (active + closed)',
        params: Type.Object({ eventid: Type.String() }),
        res: Type.Any(),
    }, async (req, res) => { /* handler removed */ });

    await schema.post('/dispatcher/events/:eventid/incidents', {
        name: 'Create Incident',
        group: 'Dispatcher',
        ...routeSecurity(),
        description: 'Create an incident in an event (number assigned server-side)',
        params: Type.Object({ eventid: Type.String() }),
        body: Type.Object({
            type: Type.Optional(Type.String({ maxLength: INCIDENT_TYPE_FIELD_MAX })),
            address: Type.Optional(Type.String({ maxLength: ADDRESS_FIELD_MAX })),
            lat: Type.Number(),
            lon: Type.Number(),
            dispatcher: Type.Optional(Type.String({ maxLength: DISPATCHER_FIELD_MAX })),
            // Employee number of the person creating it (digits); stored as `created_by_no` while the
            // employee numbers switch is on, ignored while it is off.
            operator: Type.Optional(Type.String()),
            details: Type.Optional(Type.String({ maxLength: DETAILS_FIELD_MAX })),
            report_number: Type.Optional(Type.String()),
            caller_name: Type.Optional(Type.String()),
            caller_phone: Type.Optional(Type.String()),
        }),
        res: Type.Any(),
    }, async (req, res) => { /* handler removed */ });

    await schema.patch('/dispatcher/incidents/:incidentid', {
        name: 'Update Incident',
        group: 'Dispatcher',
        ...routeSecurity(),
        description: 'Update an incident (assign / note / close / reopen)',
        params: Type.Object({ incidentid: Type.String() }),
        body: Type.Object({
            type: Type.Optional(Type.String({ maxLength: INCIDENT_TYPE_FIELD_MAX })),
            address: Type.Optional(Type.String({ maxLength: ADDRESS_FIELD_MAX })),
            lat: Type.Optional(Type.Number()),
            lon: Type.Optional(Type.Number()),
            dispatcher: Type.Optional(Type.String({ maxLength: DISPATCHER_FIELD_MAX })),
            // Employee number of the person making this change (switch on only); stamps every note it adds.
            operator: Type.Optional(Type.String()),
            // Not capped by the schema: the saved text is accepted as it is, a new text is checked by nextDetails.
            details: Type.Optional(Type.String()),
            report_number: Type.Optional(Type.String()),
            core_event_id: Type.Optional(Type.String({ maxLength: 200 })),
            // The id CloudTAK no longer has; see nextCoreEventId in <fields-pure>.
            replace_core_event_id: Type.Optional(Type.String({ maxLength: 200 })),
            status: Type.Optional(Type.Union([Type.Literal('active'), Type.Literal('closed')])),
            // Read only when status goes active → closed (required then); see <disposition-pure>.
            disposition: Type.Optional(Type.String()),
            disposition_note: Type.Optional(Type.String()),
            // Read only when status goes closed → active (required then); written as a "Reopened: …" note.
            reopen_reason: Type.Optional(Type.String()),
            assigned: Type.Optional(Type.Array(Type.Any())),
            notes: Type.Optional(Type.Array(Type.Any())),
            // One note to add to the incident's current notes (see <notes-pure>).
            note_add: Type.Optional(Type.String({ maxLength: NOTE_TEXT_MAX * 2 })),
        }),
        res: Type.Any(),
    }, async (req, res) => { /* handler removed */ });

    await schema.post('/dispatcher/incidents/:incidentid/units', {
        name: 'Assign Units',
        group: 'Dispatcher',
        ...routeSecurity(),
        description: 'Assign one or more units to an incident (each starts as Assigned, stamped now)',
        params: Type.Object({ incidentid: Type.String() }),
        body: Type.Object({
            units: Type.Array(Type.Object({ uid: Type.String(), callsign: Type.String() })),
            operator: Type.Optional(Type.String()),
        }),
        res: Type.Any(),
    }, async (req, res) => { /* handler removed */ });

    await schema.patch('/dispatcher/incidents/:incidentid/units/:uid', {
        name: 'Update Unit Status',
        group: 'Dispatcher',
        ...routeSecurity(),
        description: 'Mark a unit On Scene or Cleared (the server stamps the time)',
        params: Type.Object({ incidentid: Type.String(), uid: Type.String() }),
        body: Type.Object({
            status: Type.Union([Type.Literal('on_scene'), Type.Literal('cleared')]),
            operator: Type.Optional(Type.String()),
        }),
        res: Type.Any(),
    }, async (req, res) => { /* handler removed */ });

    await schema.delete('/dispatcher/incidents/:incidentid/units/:uid', {
        name: 'Remove Unit',
        group: 'Dispatcher',
        ...routeSecurity(),
        description: 'Take a unit off the incident record (for a unit assigned by mistake)',
        params: Type.Object({ incidentid: Type.String(), uid: Type.String() }),
        query: Type.Object({
            // Which trip: that row's assigned time ('' for an old row with none). Left out, every row
            // of the unit goes (older plugin builds, where a unit had one row).
            at: Type.Optional(Type.String()),
        }),
        res: Type.Any(),
    }, async (req, res) => { /* handler removed */ });

    await schema.post('/dispatcher/incidents/:incidentid/callers', {
        name: 'Add Caller',
        group: 'Dispatcher',
        ...routeSecurity(),
        description: 'Add a caller to an incident (the first caller becomes primary)',
        params: Type.Object({ incidentid: Type.String() }),
        body: Type.Object({
            name: Type.Optional(Type.String()),
            phone: Type.Optional(Type.String()),
            note: Type.Optional(Type.String()),
            time: Type.Optional(Type.String()),
            primary: Type.Optional(Type.Boolean()),
            // Employee number of who took this call (employee numbers on); stored as `taken_by`.
            operator: Type.Optional(Type.String()),
        }),
        res: Type.Any(),
    }, async (req, res) => { /* handler removed */ });

    await schema.patch('/dispatcher/incidents/:incidentid/callers/:callerid', {
        name: 'Update Caller',
        group: 'Dispatcher',
        ...routeSecurity(),
        description: 'Edit a caller, or make them the primary caller',
        params: Type.Object({ incidentid: Type.String(), callerid: Type.String() }),
        body: Type.Object({
            name: Type.Optional(Type.String()),
            phone: Type.Optional(Type.String()),
            note: Type.Optional(Type.String()),
            time: Type.Optional(Type.String()),
            primary: Type.Optional(Type.Literal(true)),
        }),
        res: Type.Any(),
    }, async (req, res) => { /* handler removed */ });

    await schema.delete('/dispatcher/incidents/:incidentid/callers/:callerid', {
        name: 'Remove Caller',
        group: 'Dispatcher',
        ...routeSecurity(),
        description: 'Remove a caller (if it was primary, the first remaining caller becomes primary)',
        params: Type.Object({ incidentid: Type.String(), callerid: Type.String() }),
        res: Type.Any(),
    }, async (req, res) => { /* handler removed */ });

}
