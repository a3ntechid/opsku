import { error } from '@sveltejs/kit';
import type { PageServerLoad } from './$types';

export const load: PageServerLoad = ({ locals }) => {
	if (locals.user?.role !== 'admin') {
		throw error(403, 'Hanya administrator yang dapat mengakses pengaturan pengguna.');
	}
	return {};
};
