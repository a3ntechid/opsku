import type { LayoutServerLoad } from './$types';

export const load: LayoutServerLoad = ({ locals }) => {
	return {
		user: locals.user,
		csrf: locals.csrf,
		reauthenticatedAt: locals.reauthenticatedAt,
		totpEnabled: locals.totpEnabled,
		ssoLinked: locals.ssoLinked,
		isPublic: locals.isPublic
	};
};
