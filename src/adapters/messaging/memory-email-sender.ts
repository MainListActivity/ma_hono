import type { EmailMessage, EmailSender } from "../../domain/messaging/types";

/** 测试用内存实现：捕获发出的邮件，供测试断言与提取链接。 */
export class MemoryEmailSender implements EmailSender {
  private readonly messages: EmailMessage[] = [];

  async send(message: EmailMessage): Promise<void> {
    this.messages.push(message);
  }

  listMessages(): EmailMessage[] {
    return [...this.messages];
  }

  lastMessage(): EmailMessage | undefined {
    return this.messages[this.messages.length - 1];
  }
}
