// The existing production slot remains daily until an operator replaces it.
// A distinct expression keeps the email drill dispatch completely separate.
export const IDENTITY_DAILY_CRON = "17 19 * * *";
export const WORKSPACE_RECEIPT_SWEEP_CRON = "2,7,12,17,22,27,32,37,42,47,52,57 * * * *";
const MAIL_SMOKE_CRON = "*/5 * * * *";

export async function dispatchIdentitySchedule(event: unknown, tasks: {
  emailDrill(): Promise<void>;
  workspaceReceipts(scheduledTime: number | null): Promise<void>;
  daily(beforeUserPurge: () => Promise<void>): Promise<void>;
}): Promise<void> {
  if (typeof event !== "object" || event === null) return;
  const cron = Reflect.get(event, "cron");
  const receivedTime = Reflect.get(event, "scheduledTime");
  const date = Number.isSafeInteger(receivedTime) ? new Date(receivedTime) : null;
  const scheduledTime = date && Number.isFinite(date.getTime()) ? date.getTime() : null;
  if (cron === MAIL_SMOKE_CRON) {
    await tasks.emailDrill();
  } else if (cron === IDENTITY_DAILY_CRON) {
    await tasks.daily(() => tasks.workspaceReceipts(scheduledTime));
  } else if (cron === WORKSPACE_RECEIPT_SWEEP_CRON && scheduledTime !== null
    && date !== null && date.getUTCMinutes() % 5 === 2) {
    if (date.getUTCHours() === 19 && date.getUTCMinutes() === 17) {
      // Use the scheduled time, not the execution time, when delivery is late.
      // The two jobs use separate stores; a failing daily job must not skip the sweep.
      await tasks.workspaceReceipts(scheduledTime);
      await tasks.daily(async () => {});
    } else {
      await tasks.workspaceReceipts(scheduledTime);
    }
  }
}
