import { z } from 'zod';

export const JwkSchema = z
  .record(z.string(), z.unknown())
  .refine((k) => typeof k.kty === 'string' && k.kty.length > 0, 'Valid JWK with "kty" field is required');

export const PublicJwkSchema = JwkSchema.refine((k) => !('d' in k) || k.d === undefined, 'Private JWK not allowed');

export const ServerUserRoleSchema = z.enum(['admin', 'member']);
export type ServerUserRole = z.infer<typeof ServerUserRoleSchema>;

export const UserPublicKeysSchema = z.object({
  signingKeyJwk: PublicJwkSchema,
  encryptionKeyJwk: PublicJwkSchema
});

export const UserSchema = z.object({
  id: z.string(),
  email: z.string().email(),
  role: ServerUserRoleSchema.default('member'),
  publicKeys: UserPublicKeysSchema,
  createdAt: z.string()
});

export const RegisterUserInputSchema = z.object({
  email: z.string().email(),
  publicKeys: UserPublicKeysSchema,
  token: z.string().optional()
});

export const RotateKeysInputSchema = z.object({
  publicKeys: UserPublicKeysSchema
});

export const InviteTokenSchema = z.object({
  id: z.string(),
  email: z.string().email(),
  role: ServerUserRoleSchema.default('member'),
  token: z.string().optional(),
  invitedBy: z.string(),
  expiresAt: z.string().optional(),
  createdAt: z.string()
});

export const CreateInviteInputSchema = z.object({
  email: z.string().email(),
  role: ServerUserRoleSchema.default('member'),
  expiresAt: z.string().optional()
});

export const UpdateUserRoleInputSchema = z.object({
  role: ServerUserRoleSchema
});

export type UserPublicKeysDTO = z.infer<typeof UserPublicKeysSchema>;
export type UserDTO = z.infer<typeof UserSchema>;
export type RegisterUserInputDTO = z.infer<typeof RegisterUserInputSchema>;
export type RotateKeysInputDTO = z.infer<typeof RotateKeysInputSchema>;
export type InviteTokenDTO = z.infer<typeof InviteTokenSchema>;
export type CreateInviteInputDTO = z.infer<typeof CreateInviteInputSchema>;
export type UpdateUserRoleInputDTO = z.infer<typeof UpdateUserRoleInputSchema>;
