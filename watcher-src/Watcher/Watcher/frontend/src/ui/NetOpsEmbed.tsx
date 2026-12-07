import { Box } from '@mui/material';

/**
 * NetOps · Local Network — the module lives inside this Watcher instance, at /netops/
 * (a Django app of the same project, netops_local). It is embedded here so the page
 * keeps Watcher's own sidebar, header and session, and is reachable from the menu.
 */
export default function NetOpsEmbed() {
    return (
        <Box
            component="iframe"
            src="/netops/?embed=1"
            title="NetOps · Local Network"
            sx={{ width: '100%', height: 'calc(100vh - 120px)', minHeight: 640, border: 0, borderRadius: 2, bgcolor: 'background.paper' }}
        />
    );
}
