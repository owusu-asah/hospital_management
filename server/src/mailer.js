import nodemailer from 'nodemailer';

export function getMailer(env = process.env) {
  const settings = {
    host: env.SMTP_HOST?.trim(),
    port: Number(env.SMTP_PORT || 587),
    user: env.SMTP_USER?.trim(),
    password: env.SMTP_PASSWORD,
    from: env.SMTP_FROM?.trim()
  };
  const secureRequested = String(env.SMTP_SECURE || '').toLowerCase() === 'true';
  const configured = Boolean(settings.host || settings.user || settings.password || settings.from || secureRequested);
  if (!configured) return null;
  if (!settings.host || !settings.user || !settings.password || !settings.from ||
      !Number.isInteger(settings.port) || settings.port < 1 || settings.port > 65535) {
    const error = new Error('SMTP configuration is incomplete. Set SMTP_HOST, SMTP_PORT, SMTP_USER, SMTP_PASSWORD, and SMTP_FROM.');
    error.code = 'SMTP_CONFIG_INVALID';
    throw error;
  }

  const transporter = nodemailer.createTransport({
    host: settings.host,
    port: settings.port,
    secure: secureRequested,
    auth: { user: settings.user, pass: settings.password },
    connectionTimeout: 10000,
    greetingTimeout: 10000,
    socketTimeout: 15000
  });
  return {
    sendPasswordReset: (email, url) => transporter.sendMail({
      from: settings.from,
      to: email,
      subject: 'Reset your HOSP account password',
      text: `Use this one-time link to reset your HOSP password. It expires in 30 minutes:\n\n${url}\n\nIf you did not request this, you can ignore this email.`
    }),
    sendEmailVerification: (email, url) => transporter.sendMail({
      from: settings.from,
      to: email,
      subject: 'Verify your HOSP account email',
      text: `Use this one-time link to verify your HOSP account email. It expires in 24 hours:\n\n${url}\n\nIf you did not request this, you can ignore this email.`
    })
  };
}
