import { z } from 'zod';

export const EncryptedSecretsEnvelopeSchema = z.object({
  jwe: z.string().min(1),
  version: z.number().int().min(1).default(1)
});

export const WrappedProjectKeySchema = z.object({
  jwe: z.string().min(1),
  alg: z.enum(['ECDH-ES+A256KW', 'A256KW']),
  kid: z.string().optional()
});

export const SecretsResponseSchema = z.object({
  projectId: z.string(),
  environment: z.string(),
  secretsPayload: EncryptedSecretsEnvelopeSchema,
  encryptedProjectKey: WrappedProjectKeySchema,
  version: z.number().int().min(1),
  updatedAt: z.string()
});

export const UploadSecretsInputSchema = z.object({
  projectId: z.string(),
  environment: z.string(),
  secretsPayload: EncryptedSecretsEnvelopeSchema,
  projectKeys: z.record(z.string(), WrappedProjectKeySchema)
});

export type EncryptedSecretsEnvelopeDTO = z.infer<typeof EncryptedSecretsEnvelopeSchema>;
export type WrappedProjectKeyDTO = z.infer<typeof WrappedProjectKeySchema>;
export type SecretsResponseDTO = z.infer<typeof SecretsResponseSchema>;
export type UploadSecretsInputDTO = z.infer<typeof UploadSecretsInputSchema>;
