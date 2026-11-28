import { buildApp } from './app.ts';
import { config } from './config.ts';

const { app } = await buildApp();

const shutdown = async (signal: string) => {
  app.log.info({ signal }, 'Shutting down IP-Lens server...');
  await app.close();
  process.exit(0);
};

process.on('SIGINT', () => void shutdown('SIGINT'));
process.on('SIGTERM', () => void shutdown('SIGTERM'));

try {
  await app.listen({ port: config.port, host: config.host });
  app.log.info(`IP-Lens server listening on http://${config.host}:${config.port}`);
} catch (err) {
  app.log.error(err);
  process.exit(1);
}
