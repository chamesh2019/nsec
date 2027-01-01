import { z } from 'zod';
import { WrappedProjectKeySchema } from './secrets.schema.js';

export const ProjectMemberRoleSchema = z.enum(['admin', 'developer', 'viewer']);
export type ProjectMemberRole = z.infer<typeof ProjectMemberRoleSchema>;

export const ProjectMemberSchema = z.object({
  userId: z.string(),
  email: z.string().email(),
  role: ProjectMemberRoleSchema,
  environments: z.array(z.string()),
  joinedAt: z.string()
});

export const ProjectSchema = z.object({
  id: z.string(),
  name: z.string(),
  environments: z.array(z.string()),
  members: z.array(ProjectMemberSchema).default([]),
  createdAt: z.string(),
  updatedAt: z.string()
});

export const ServiceTokenSchema = z.object({
  id: z.string(),
  projectId: z.string(),
  environment: z.string(),
  name: z.string(),
  token: z.string().optional(),
  expiresAt: z.string().optional(),
  createdAt: z.string()
});

export const CreateServiceTokenInputSchema = z.object({
  id: z.string().min(1),
  environment: z.string().min(1),
  name: z.string().min(1),
  authHash: z.string().min(32),
  wrappedProjectKey: WrappedProjectKeySchema,
  expiresAt: z.string().optional()
});

export const AddMemberInputSchema = z.object({
  projectId: z.string(),
  email: z.string().email(),
  role: ProjectMemberRoleSchema.default('developer'),
  environments: z.array(z.string()),
  environmentKeys: z.record(z.string(), WrappedProjectKeySchema)
});

export type ProjectDTO = z.infer<typeof ProjectSchema>;
export type ProjectMemberDTO = z.infer<typeof ProjectMemberSchema>;
export type ServiceTokenDTO = z.infer<typeof ServiceTokenSchema>;
export type CreateServiceTokenInputDTO = z.infer<typeof CreateServiceTokenInputSchema>;
export type AddMemberInputDTO = z.infer<typeof AddMemberInputSchema>;
