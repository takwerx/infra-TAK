// Test fixture (ops #1523). Route definitions of server/plugin-cam-depot.ts from dfndr13/cloudtak-plugin-cam-depot at a18feda, before the 14.21.1 fix.
// Handler bodies removed; route options and security helpers are as published.
export default async function router(schema: Schema, config: ConfigStateless) {
    await schema.get('/cam-depot/states', {
        name: 'Cam Depot States',
        group: 'CamDepot',
        description: 'States and provinces this server has traffic cameras for',
        res: Type.Object({
            catalog: Type.Object({
                available: Type.Boolean(),
                generated: Type.String(),
                credit: Type.String(),
            }),
            items: Type.Array(Type.Object({
                id: Type.String(),
                name: Type.String(),
                country: Type.String(),
                cameras: Type.Integer(),
            })),
        }),
    }, async (req, res) => { /* handler removed */ });

    await schema.post('/cam-depot/sync', {
        name: 'Cam Depot Sync',
        group: 'CamDepot',
        description: 'Check the camera catalog for changes (at most once per 10 minutes per server)',
        res: Type.Object({
            checked: Type.Boolean(),
            generated: Type.String(),
            available: Type.Boolean(),
        }),
    }, async (req, res) => { /* handler removed */ });

    await schema.get('/cam-depot/cameras', {
        name: 'Cam Depot Cameras',
        group: 'CamDepot',
        description: 'Traffic cameras for one state or province',
        query: Type.Object({
            state: Type.String({ pattern: '^[A-Z]{2}$' }),
        }),
        res: Type.Object({
            state: Type.String(),
            version: Type.Integer(),
            attribution: Type.String(),
            updated: Type.String(),
            providers: Type.Array(Type.Object({
                id: Type.String(),
                attribution: Type.String(),
                license: Type.String(),
                license_url: Type.String(),
            })),
            items: Type.Array(CameraJson),
        }),
    }, async (req, res) => { /* handler removed */ });

    await schema.get('/cam-depot/search', {
        name: 'Cam Depot Search',
        group: 'CamDepot',
        description: 'Find cameras by name, road or county in every state (loads every state file once per catalog publish)',
        query: Type.Object({
            q: Type.String({ minLength: 2, maxLength: 100 }),
            /** States the browser already searches itself, comma separated */
            exclude: Type.Optional(Type.String({ pattern: '^([A-Z]{2})?(,[A-Z]{2})*$' })),
        }),
        res: Type.Object({
            complete: Type.Boolean(),
            total: Type.Integer(),
            items: Type.Array(CameraJson),
        }),
    }, async (req, res) => { /* handler removed */ });

    await schema.get('/cam-depot/status', {
        name: 'Cam Depot Status',
        group: 'CamDepot',
        description: 'Offline cameras of one state; polled by the browser while cameras are on the map (keeps the 15 s status feed poll running)',
        query: Type.Object({
            state: Type.String({ pattern: '^[A-Z]{2}$' }),
            /** The version the browser last saw: unchanged = nothing to send */
            version: Type.Optional(Type.Integer({ minimum: 0 })),
        }),
        res: Type.Object({
            version: Type.Integer(),
            changed: Type.Boolean(),
            offline: Type.Array(Type.String()),
        }),
    }, async (req, res) => { /* handler removed */ });

    await schema.get('/cam-depot/still/:camera.jpg', {
        name: 'Cam Depot Picture',
        group: 'CamDepot',
        description: 'Current picture of a catalog camera without its own picture link; no login (loaded by the video pane), known cameras only',
        params: Type.Object({
            camera: Type.String({ pattern: '^cd\\.[A-Z]{2}\\.[A-Za-z0-9._-]{1,70}$' }),
        }),
    }, async (req, res) => { /* handler removed */ });

}
