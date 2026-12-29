// Test fixture (ops #1523). Route definitions of server/plugin-terrain-data-downloader.ts from ValleyTacticalSolutions/cloudtak-plugin-terrain-data-downloader at main ce9f280.
// Handler bodies removed; route options and security helpers are as published.
export default async function router(schema: Schema, config: ConfigStateless) {
    await schema.get(`${PREFIX}/states`, {
        name: 'List States',
        group: 'PluginTerrainDataDownloader',
        description: 'US states/territories available to the Terrain Data Downloader',
        res: Type.Object({
            total: Type.Integer(),
            items: Type.Array(Type.Object({ slug: Type.String(), abbr: Type.String(), name: Type.String(), area: Type.Integer() })),
        }),
    }, async (req, res) => { /* handler removed */ });

    await schema.get(`${PREFIX}/categories`, {
        name: 'List Snapping Categories',
        group: 'PluginTerrainDataDownloader',
        description: 'Line categories that can be included in the snapping layer',
        res: Type.Object({
            total: Type.Integer(),
            items: Type.Array(Type.Object({ id: Type.String(), label: Type.String(), description: Type.String(), default: Type.Boolean() })),
        }),
    }, async (req, res) => { /* handler removed */ });

    await schema.get(`${PREFIX}/status`, {
        name: 'Get Status',
        group: 'PluginTerrainDataDownloader',
        description: 'The master terrain and snapping layers, the default terrain, and layers left by earlier plugin versions',
        res: Type.Object({
            terrain: Type.Union([Type.Null(), MasterTerrain]),
            snapping: Type.Union([Type.Null(), MasterSnap]),
            defaultTerrain: Type.Union([Type.Null(), Type.Integer()]),
            legacy: Type.Array(LegacyLayer),
            running: Type.Union([Type.Null(), Type.String()]),
            defaultCategories: Type.Array(Type.String()),
        }),
    }, async (req, res) => { /* handler removed */ });

    await schema.post(`${PREFIX}/plan`, {
        name: 'Plan Changes',
        group: 'PluginTerrainDataDownloader',
        description: 'Preview what a request would do to the master layers, with download estimates',
        body: JobRequest,
        res: Type.Object({
            terrain: Type.Object({
                touched: Type.Boolean(),
                states: Type.Integer(),
                maxzoom: Type.Integer(),
                tiles: Type.Integer(),
                newTiles: Type.Integer(),
                bytes: Type.Integer(),
                limit: Type.Integer(),
            }),
            snapping: Type.Object({
                touched: Type.Boolean(),
                states: Type.Integer(),
                downloads: Type.Array(Type.String()),
                download: Type.Integer(),
                categoriesChanged: Type.Boolean(),
            }),
        }),
    }, async (req, res) => { /* handler removed */ });

    await schema.post(`${PREFIX}/job`, {
        name: 'Start Job',
        group: 'PluginTerrainDataDownloader',
        description: 'Queue a change to the master layers; jobs run one at a time, each on top of the previous result',
        body: JobRequest,
        res: JobSchema,
    }, async (req, res) => { /* handler removed */ });

    await schema.get(`${PREFIX}/job`, {
        name: 'List Jobs',
        group: 'PluginTerrainDataDownloader',
        description: 'Recent jobs on this API instance (kept in memory, cleared on API restart)',
        res: Type.Object({ total: Type.Integer(), items: Type.Array(JobSchema) }),
    }, async (req, res) => { /* handler removed */ });

    await schema.get(`${PREFIX}/job/:jobid`, {
        name: 'Get Job',
        group: 'PluginTerrainDataDownloader',
        description: 'Job status, progress and summary',
        params: Type.Object({ jobid: Type.String() }),
        res: JobSchema,
    }, async (req, res) => { /* handler removed */ });

    await schema.delete(`${PREFIX}/job/:jobid`, {
        name: 'Cancel Job',
        group: 'PluginTerrainDataDownloader',
        description: 'Cancel a queued or running job (the master layers stay as they were)',
        params: Type.Object({ jobid: Type.String() }),
        res: JobSchema,
    }, async (req, res) => { /* handler removed */ });

}
