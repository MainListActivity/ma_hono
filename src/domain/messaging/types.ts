export type EmailLocale = "zh" | "en";

export interface EmailMessage {
  to: string;
  subject: string;
  text: string;
  html: string;
}

/**
 * 供应商无关的邮件投递接口。生产部署默认不配置 sender（fail-closed）；
 * 接入真实供应商（事务性邮件服务）时在适配层实现该接口。
 */
export interface EmailSender {
  send(message: EmailMessage): Promise<void>;
}
