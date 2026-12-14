// Aegis RMM Desktop UI — 1-Click Cloudflare Setup Wizard Placeholder (React + TypeScript)
export interface SetupWizardForm {
  accountId: string;
  scopedApiToken: string; // D1 + Workers + Pages only
  orgName: string;
  projectPrefix: string;
}

export function App() {
  return null; // Wire to Tauri `invoke('run_cloudflare_setup_wizard', { request })`
}
