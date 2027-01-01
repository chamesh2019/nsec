import type { ProjectDTO, ProjectMemberDTO, ProjectMemberRole, UserDTO } from '@nsec/core';

export function getProjectMember(project: ProjectDTO, userId: string): ProjectMemberDTO | undefined {
  return project.members.find((m) => m.userId === userId);
}

export function checkProjectAccess(
  project: ProjectDTO,
  user: UserDTO,
  allowedRoles: ProjectMemberRole[],
  environment?: string
): { allowed: boolean; error?: string } {
  const member = getProjectMember(project, user.id);
  if (!member) {
    return { allowed: false, error: `User "${user.email}" is not a member of project "${project.name}".` };
  }
  if (!allowedRoles.includes(member.role)) {
    return {
      allowed: false,
      error: `Project role "${member.role}" is not permitted for this action (requires: ${allowedRoles.join(', ')}).`
    };
  }
  if (environment && !member.environments.includes('*') && !member.environments.includes(environment)) {
    return {
      allowed: false,
      error: `User "${user.email}" does not have access to environment "${environment}" in project "${project.name}".`
    };
  }
  return { allowed: true };
}
