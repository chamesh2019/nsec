import { AuthenticationV1Api, KubeConfig } from '@kubernetes/client-node';

export interface TokenReviewResult {
  authenticated: boolean;
  namespace?: string;
  serviceAccount?: string;
  error?: string;
}

export interface TokenReviewVerifier {
  verifyServiceAccountToken(token: string, audience: string): Promise<TokenReviewResult>;
}

export class KubernetesTokenReviewVerifier implements TokenReviewVerifier {
  private readonly authApi: AuthenticationV1Api;

  constructor(kubeConfig?: KubeConfig) {
    const kc = kubeConfig || new KubeConfig();
    if (!kubeConfig) {
      kc.loadFromDefault();
    }
    this.authApi = kc.makeApiClient(AuthenticationV1Api);
  }

  async verifyServiceAccountToken(token: string, audience: string): Promise<TokenReviewResult> {
    try {
      const review = await this.authApi.createTokenReview({
        body: {
          apiVersion: 'authentication.k8s.io/v1',
          kind: 'TokenReview',
          spec: {
            token,
            audiences: [audience]
          }
        }
      });

      const status = review.status;
      if (!status?.authenticated || !status.user?.username) {
        return {
          authenticated: false,
          error: status?.error || 'ServiceAccount token rejected by Kubernetes TokenReview.'
        };
      }

      const parts = status.user.username.split(':');
      if (parts.length !== 4 || parts[0] !== 'system' || parts[1] !== 'serviceaccount') {
        return {
          authenticated: false,
          error: `Unsupported TokenReview username format: ${status.user.username}`
        };
      }

      return {
        authenticated: true,
        namespace: parts[2],
        serviceAccount: parts[3]
      };
    } catch (err: unknown) {
      return {
        authenticated: false,
        error: (err as Error)?.message || 'TokenReview API call failed.'
      };
    }
  }
}
