#ifdef CONFIG_KSU_SUSFS
#include <linux/susfs_def.h>
extern struct work_struct susfs_extra_works;

static inline void ksu_handle_extra_susfs_work(void)
{
	if (work_pending(&susfs_extra_works))
		return;

	schedule_work(&susfs_extra_works);
}
#endif

static __always_inline void ksu_handle_setresuid_cred(struct cred *new, const struct cred *old)
{
	if (!new || !old)
		return;

	uid_t new_uid = ksu_get_uid_t(new->uid);
	uid_t old_uid = ksu_get_uid_t(old->uid);

	// old process is not root, ignore it.
	if (unlikely(!!old_uid))
		return;

	if (IS_ENABLED(CONFIG_KSU_DEBUG))
		pr_info("handle_setresuid from %d to %d\n", old_uid, new_uid);

#ifdef CONFIG_KSU_SUSFS
	// We only interest in processes spawned by zygote or zygote_next
	if (susfs_is_sid_equal(old, susfs_zygote_sid)) {
		// Check if spawned process is isolated service first, and force to do umount if so
		if (is_isolated_process(new_uid)) {
			susfs_set_current_proc_no_su();
			susfs_set_current_proc_umounted();
			goto do_susfs_umount;
		}

		if (likely(ksu_is_manager_appid_valid()) && unlikely(is_uid_manager(new_uid)))
			goto install_ksu_fd;

		if (likely(is_appuid(new_uid) && ksu_uid_should_umount(new_uid))) {
			susfs_set_current_proc_no_su();
			susfs_set_current_proc_umounted();
			goto do_susfs_umount;
		}

		if (ksu_is_allow_uid_for_current(new_uid))
			goto kill_seccomp;

		// Process not umounted but also root not allowed
		susfs_set_current_proc_no_su();
		return;
	}

	if (susfs_is_sid_equal(old, susfs_zygote_next_sid)) {
		// Check if spawned process is isolated service first, and force to do umount if so
		if (is_isolated_process(new_uid)) {
			susfs_set_current_proc_no_su();
			susfs_set_current_proc_umounted();
			susfs_set_current_proc_umounted_for_zygote_next();
			goto do_susfs_work;
		}

		if (likely(ksu_is_manager_appid_valid()) && unlikely(is_uid_manager(new_uid)))
			goto install_ksu_fd;

		if (likely(is_appuid(new_uid) && ksu_uid_should_umount(new_uid))) {
			susfs_set_current_proc_no_su();
			susfs_set_current_proc_umounted();
			susfs_set_current_proc_umounted_for_zygote_next();
			goto do_susfs_work;
		}

		if (ksu_is_allow_uid_for_current(new_uid))
			goto kill_seccomp;

		// Process not umounted but also root not allowed
		susfs_set_current_proc_no_su();
		return;
	}
#endif

	// we dont have those new fancy things upstream has
	// lets just do the original thing where we disable seccomp
	if (unlikely(is_uid_manager(new_uid)))
		goto install_ksu_fd;

	if (ksu_is_allow_uid_for_current(new_uid))
		goto kill_seccomp;

	// Handle kernel umount
	ksu_handle_umount(new, old);
	return;

#ifdef CONFIG_KSU_SUSFS
do_susfs_umount:
	// Handle kernel umount
	ksu_handle_umount(new, old);
do_susfs_work:
	// Handle extra susfs work
	ksu_handle_extra_susfs_work();
	return;
#endif

install_ksu_fd:
	pr_info("install fd for manager: %d\n", new_uid);
	ksu_install_fd();

kill_seccomp:
	disable_seccomp();
	set_thread_flag(TIF_KSU_MANAGED); // sucompat fast-path
	return;
}
