//! The profiles file's trust predicates, with synthetic owners: who may
//! have written the file that decides where credentials go.

#[test]
fn the_owner_policy_takes_only_the_process_user() {
    use skeg_cli::profile::trust::{Owner, Process, profile_file_policy};
    let me = Process { euid: 501 };
    assert!(
        profile_file_policy(
            Owner {
                mode: 0o100600,
                uid: 501
            },
            &me
        )
        .is_ok()
    );
    assert!(
        profile_file_policy(
            Owner {
                mode: 0o100644,
                uid: 501
            },
            &me
        )
        .is_ok()
    );
    assert!(
        profile_file_policy(
            Owner {
                mode: 0o100600,
                uid: 502
            },
            &me
        )
        .unwrap_err()
        .contains("uid 502")
    );
    assert!(
        profile_file_policy(
            Owner {
                mode: 0o100620,
                uid: 501
            },
            &me
        )
        .is_err()
    );
    assert!(
        profile_file_policy(
            Owner {
                mode: 0o100602,
                uid: 501
            },
            &me
        )
        .is_err()
    );
    let root = Process { euid: 0 };
    assert!(
        profile_file_policy(
            Owner {
                mode: 0o100600,
                uid: 501
            },
            &root
        )
        .unwrap_err()
        .contains("uid 501")
    );
    assert!(
        skeg_cli::profile::trust::acl_verdict(Err(std::io::Error::other("cannot read"))).is_err(),
        "an ACL that cannot be read is taken for none"
    );
}
