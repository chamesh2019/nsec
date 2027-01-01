import fs from 'node:fs/promises';
import path from 'node:path';

export type SecretOutputFormat = 'files' | 'dotenv' | 'json' | 'template';

export interface RenderOptions {
  outputDir: string;
  format: SecretOutputFormat;
  templateContent?: string;
  templateFile?: string;
  templateOutput?: string;
}

async function atomicWriteFile(filePath: string, content: string): Promise<void> {
  const dir = path.dirname(filePath);
  await fs.mkdir(dir, { recursive: true, mode: 0o700 });
  const tempPath = `${filePath}.${process.pid}.${Date.now()}.tmp`;
  await fs.writeFile(tempPath, content, { encoding: 'utf-8', mode: 0o600 });
  if (process.platform !== 'win32') {
    await fs.chmod(tempPath, 0o600);
  }
  await fs.rename(tempPath, filePath);
}

function escapeDotenvValue(value: string): string {
  return value.replace(/\\/g, '\\\\').replace(/"/g, '\\"').replace(/\n/g, '\\n').replace(/\r/g, '\\r');
}

export function renderTemplateString(template: string, secrets: Record<string, string>): string {
  return template.replace(/\{\{\s*\.Secrets\.([A-Za-z_][A-Za-z0-9_]*)\s*\}\}/g, (_match, key: string) => {
    return Object.hasOwn(secrets, key) ? secrets[key] : '';
  });
}

export class SecretRenderer {
  private readonly managedKeys = new Set<string>();

  async render(secrets: Record<string, string>, options: RenderOptions): Promise<string[]> {
    await fs.mkdir(options.outputDir, { recursive: true, mode: 0o700 });
    const writtenFiles: string[] = [];

    if (options.format === 'files') {
      const nextKeys = new Set<string>();
      for (const [key, value] of Object.entries(secrets)) {
        const safeName = path.basename(key);
        if (!safeName || safeName === '.' || safeName === '..') continue;
        const target = path.join(options.outputDir, safeName);
        await atomicWriteFile(target, value);
        writtenFiles.push(target);
        nextKeys.add(safeName);
      }

      // Remove stale keys previously written by this renderer
      for (const oldKey of this.managedKeys) {
        if (!nextKeys.has(oldKey)) {
          try {
            await fs.unlink(path.join(options.outputDir, oldKey));
          } catch {
            // already removed
          }
        }
      }
      this.managedKeys.clear();
      for (const k of nextKeys) this.managedKeys.add(k);
      return writtenFiles;
    }

    if (options.format === 'dotenv') {
      const lines = Object.keys(secrets)
        .sort()
        .map((k) => `${k}="${escapeDotenvValue(secrets[k])}"`);
      const target = path.join(options.outputDir, '.env');
      await atomicWriteFile(target, lines.join('\n') + (lines.length > 0 ? '\n' : ''));
      return [target];
    }

    if (options.format === 'json') {
      const target = path.join(options.outputDir, 'secrets.json');
      await atomicWriteFile(target, JSON.stringify(secrets, null, 2));
      return [target];
    }

    if (options.format === 'template') {
      let tpl = options.templateContent;
      if (!tpl && options.templateFile) {
        tpl = await fs.readFile(options.templateFile, 'utf-8');
      }
      if (tpl === undefined) {
        throw new Error('Template format requires templateContent or templateFile.');
      }
      const rendered = renderTemplateString(tpl, secrets);
      const outName = options.templateOutput || 'config.rendered';
      const target = path.isAbsolute(outName) ? outName : path.join(options.outputDir, outName);
      await atomicWriteFile(target, rendered);
      return [target];
    }

    throw new Error(`Unsupported output format: ${String(options.format)}`);
  }
}
