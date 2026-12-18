type D1 = { binding: string; database_name: string; database_id: string; migrations_dir: string };
type WorkerConfig = Record<string, unknown> & { name: string; d1_databases: D1[] };

export function parseJsonc(text: string): WorkerConfig;
export function checkTemplate(config: WorkerConfig): void;
export function checkResolved(config: WorkerConfig): { identity: D1; receipt: D1 };
export function renderDeployment(config: WorkerConfig, input: {
  root: string;
  identityId: string;
  receiptId: string;
  kvIds?: Record<string, string | undefined>;
}): WorkerConfig;
export function guardBuild(environment: Record<string, string | undefined>): void;
