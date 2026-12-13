const root = "example.test";
const email = "d63-verify@qa.example.test";
export const mailFixture = {
  EMAIL_MODE: "qa", EMAIL_QA_RECIPIENT: email, EMAIL_QA_USER_ID: crypto.randomUUID(),
  EMAIL_QA_PROOF_KEY: "a1".repeat(32), RESEND_API_KEY: "synthetic", EMAIL_FROM: "mail@example.test",
  EMAIL_FROM_DOMAIN: root, EMAIL_ALERT_URL: "https://ops.example.test/rpc", EMAIL_ALERT_NS: "example",
  EMAIL_ALERT_DB: "example", EMAIL_ALERT_ACCESS: "example", EMAIL_ALERT_SOURCE: "example",
  EMAIL_ALERT_KEY: "synthetic"
};
