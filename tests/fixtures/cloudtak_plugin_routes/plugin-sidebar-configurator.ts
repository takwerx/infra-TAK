// Test fixture (ops #1523). Route definitions of server/plugin-sidebar-configurator.ts from ValleyTacticalSolutions/cloudtak-plugin-sidebar-configurator at e142fe5, before the 14.21.1 fix.
// Handler bodies removed; route options and security helpers are as published.
export default async function router(schema: Schema, config: ConfigStateless) {
  await schema.get('/sidebar-config', {
    name: 'Get Sidebar Config',
    group: 'SidebarConfigurator',
    description: 'Server-wide default sidebar layouts and apply mode',
    res: ConfigSchema,
    }, async (req, res) => { /* handler removed */ });

  await schema.put('/sidebar-config', {
    name: 'Save Sidebar Config',
    group: 'SidebarConfigurator',
    description: 'Save Off/New Users Only/Forced mode and user/admin sidebar layouts (system admin only)',
    body: Type.Object({
      mode: ModeSchema,
      manageAdminSidebar: Type.Boolean(),
      userItems: Type.Array(MenuPrefSchema),
      adminItems: Type.Array(MenuPrefSchema),
    }),
    res: ConfigSchema,
    security: Auth.security({ admin: true }),
    }, async (req, res) => { /* handler removed */ });

  await schema.post('/sidebar-config/push', {
    name: 'Push Sidebar Config',
    group: 'SidebarConfigurator',
    description: 'Force-overwrite sidebars for all non-admin users (and admins if manageAdminSidebar). Ignores New Users Only empty-only rules. Off: no-op.',
    res: PushResultSchema,
    security: Auth.security({ admin: true }),
    }, async (req, res) => { /* handler removed */ });

}
