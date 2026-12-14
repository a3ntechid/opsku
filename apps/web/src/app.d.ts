declare global {
	namespace App {
		interface OpsKuUser {
			id: string;
			name: string;
			email: string;
			role: 'viewer' | 'operator' | 'admin' | string;
			allow_shell: boolean;
		}

		interface Locals {
			user: OpsKuUser | null;
			csrf: string | null;
			reauthenticatedAt: number | null;
			totpEnabled: boolean;
			ssoLinked: boolean;
			isPublic: boolean;
		}
	}
}

export {};
