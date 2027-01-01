import { z } from 'zod';
import { PublicJwkSchema } from './auth.schema.js';
import { WrappedProjectKeySchema } from './secrets.schema.js';

export const K8sClusterAuthModeSchema = z.enum(['oidc', 'token_review']);
export type K8sClusterAuthMode = z.infer<typeof K8sClusterAuthModeSchema>;

export const K8sClusterSchema = z.object({
  id: z.string(),
  name: z.string(),
  mode: K8sClusterAuthModeSchema,
  issuer: z.string().optional(),
  jwksUri: z.string().optional(),
  kubernetesApiUrl: z.string().optional(),
  caCertPem: z.string().optional(),
  tokenReviewerJwtConfigured: z.boolean().optional(),
  createdAt: z.string()
});

export const RegisterK8sClusterInputSchema = z.object({
  name: z
    .string()
    .min(1)
    .max(64)
    .regex(/^[a-z0-9-_]+$/, 'Cluster name must be lowercase alphanumeric, dashes, or underscores.'),
  mode: K8sClusterAuthModeSchema,
  issuer: z.string().url().optional(),
  jwksUri: z.string().url().optional(),
  localJwks: z.object({ keys: z.array(PublicJwkSchema) }).optional(),
  kubernetesApiUrl: z.string().url().optional(),
  caCertPem: z.string().optional(),
  reviewerJwt: z.string().optional()
});

export const K8sRoleSchema = z.object({
  id: z.string(),
  name: z.string(),
  clusterId: z.string(),
  projectId: z.string(),
  environment: z.string(),
  allowedNamespaces: z.array(z.string()).min(1),
  allowedServiceAccounts: z.array(z.string()).min(1),
  encryptionPublicJwk: PublicJwkSchema,
  audience: z.string().default('nullsec'),
  hasWrappedKey: z.boolean().optional(),
  createdAt: z.string()
});

export const CreateK8sRoleInputSchema = z.object({
  name: z
    .string()
    .min(1)
    .max(64)
    .regex(/^[a-z0-9-_]+$/, 'Role name must be lowercase alphanumeric, dashes, or underscores.'),
  clusterId: z.string().min(1),
  environment: z.string().min(1),
  allowedNamespaces: z.array(z.string().min(1)).min(1),
  allowedServiceAccounts: z.array(z.string().min(1)).min(1),
  encryptionPublicJwk: PublicJwkSchema,
  audience: z.string().min(1).default('nullsec')
});

export const GrantK8sRoleKeyInputSchema = z.object({
  wrappedProjectKey: WrappedProjectKeySchema
});

export const K8sSecretsLoginInputSchema = z.object({
  roleName: z.string().min(1),
  serviceAccountJwt: z.string().min(1),
  projectId: z.string().optional(),
  environment: z.string().optional()
});

export type K8sClusterDTO = z.infer<typeof K8sClusterSchema>;
export type RegisterK8sClusterInputDTO = z.infer<typeof RegisterK8sClusterInputSchema>;
export type K8sRoleDTO = z.infer<typeof K8sRoleSchema>;
export type CreateK8sRoleInputDTO = z.infer<typeof CreateK8sRoleInputSchema>;
export type GrantK8sRoleKeyInputDTO = z.infer<typeof GrantK8sRoleKeyInputSchema>;
export type K8sSecretsLoginInputDTO = z.infer<typeof K8sSecretsLoginInputSchema>;
