package ProFTPD::Tests::Modules::mod_cap::sftp;

use lib qw(t/lib);
use base qw(ProFTPD::TestSuite::Child);
use strict;

use File::Spec;
use IO::Handle;
use POSIX qw(:fcntl_h);

use ProFTPD::TestSuite::FTP;
use ProFTPD::TestSuite::Utils qw(:auth :config :running :test :testsuite);

$| = 1;

my $order = 0;

my $TESTS = {
  cap_sftp_setreuid_eagain_bug3923 => {
    order => ++$order,
    test_class => [qw(bug forking mod_sftp rootprivs)],
  },

  cap_sftp_rootrevoke_off_nonroot_user_setstat_file_user_owner_other_user => {
    order => ++$order,
    test_class => [qw(forking mod_sftp rootprivs)],
  },

  cap_sftp_rootrevoke_off_nonroot_user_setstat_file_group_owner_other_user => {
    order => ++$order,
    test_class => [qw(forking mod_sftp rootprivs)],
  },

  cap_sftp_rootrevoke_off_nonroot_user_setstat_file_not_owner_other_user => {
    order => ++$order,
    test_class => [qw(forking mod_sftp rootprivs)],
  },

  cap_sftp_rootrevoke_off_nonroot_user_setstat_file_user_owner_other_group => {
    order => ++$order,
    test_class => [qw(forking mod_sftp rootprivs)],
  },

  cap_sftp_rootrevoke_off_nonroot_user_setstat_file_group_owner_other_group => {
    order => ++$order,
    test_class => [qw(forking mod_sftp rootprivs)],
  },

  cap_sftp_rootrevoke_off_nonroot_user_setstat_file_not_owner_other_group => {
    order => ++$order,
    test_class => [qw(forking mod_sftp rootprivs)],
  },

  cap_sftp_rootrevoke_off_nonroot_user_setstat_file_user_owner_own_group => {
    order => ++$order,
    test_class => [qw(forking mod_sftp rootprivs)],
  },

  cap_sftp_rootrevoke_off_nonroot_user_setstat_file_group_owner_own_group => {
    order => ++$order,
    test_class => [qw(forking mod_sftp rootprivs)],
  },

  cap_sftp_rootrevoke_off_nonroot_user_setstat_file_not_owner_own_group => {
    order => ++$order,
    test_class => [qw(forking mod_sftp rootprivs)],
  },

  cap_sftp_rootrevoke_off_nonroot_user_fsetstat_file_user_owner => {
    order => ++$order,
    test_class => [qw(forking mod_sftp rootprivs)],
  },

  cap_sftp_rootrevoke_off_nonroot_user_fsetstat_file_group_owner => {
    order => ++$order,
    test_class => [qw(forking mod_sftp rootprivs)],
  },

  cap_sftp_rootrevoke_off_nonroot_user_fsetstat_file_not_owner => {
    order => ++$order,
    test_class => [qw(forking mod_sftp rootprivs)],
  },

  cap_sftp_rootrevoke_off_nonroot_user_userowner_config_file_user_owner => {
    order => ++$order,
    test_class => [qw(forking mod_sftp rootprivs)],
  },

  cap_sftp_rootrevoke_off_nonroot_user_userowner_config_file_group_owner => {
    order => ++$order,
    test_class => [qw(forking mod_sftp rootprivs)],
  },

  cap_sftp_rootrevoke_off_nonroot_user_userowner_config_file_not_owner => {
    order => ++$order,
    test_class => [qw(forking mod_sftp rootprivs)],
  },

  cap_sftp_rootrevoke_off_nonroot_user_userowner_config_file_not_exists => {
    order => ++$order,
    test_class => [qw(forking mod_sftp rootprivs)],
  },

  cap_sftp_rootrevoke_off_nonroot_user_userowner_config_setstat_file_user_owner_other_user => {
    order => ++$order,
    test_class => [qw(forking mod_sftp rootprivs)],
  },

  cap_sftp_rootrevoke_off_nonroot_user_userowner_config_setstat_file_group_owner_other_user => {
    order => ++$order,
    test_class => [qw(forking mod_sftp rootprivs)],
  },

  cap_sftp_rootrevoke_off_nonroot_user_userowner_config_setstat_file_not_owner_other_user => {
    order => ++$order,
    test_class => [qw(forking mod_sftp rootprivs)],
  },

  cap_sftp_rootrevoke_off_nonroot_user_groupowner_config_file_user_owner => {
    order => ++$order,
    test_class => [qw(forking mod_sftp rootprivs)],
  },

  cap_sftp_rootrevoke_off_nonroot_user_groupowner_config_file_group_owner => {
    order => ++$order,
    test_class => [qw(forking mod_sftp rootprivs)],
  },

  cap_sftp_rootrevoke_off_nonroot_user_groupowner_config_file_not_owner => {
    order => ++$order,
    test_class => [qw(forking mod_sftp rootprivs)],
  },

  cap_sftp_rootrevoke_off_nonroot_user_groupowner_config_file_not_exists => {
    order => ++$order,
    test_class => [qw(forking mod_sftp rootprivs)],
  },

  cap_sftp_rootrevoke_off_root_user_setstat_file_user_owner_other_user => {
    order => ++$order,
    test_class => [qw(forking mod_sftp rootprivs)],
  },

  cap_sftp_rootrevoke_off_root_user_setstat_file_group_owner_other_user => {
    order => ++$order,
    test_class => [qw(forking mod_sftp rootprivs)],
  },

  cap_sftp_rootrevoke_off_root_user_setstat_file_not_owner_other_user => {
    order => ++$order,
    test_class => [qw(forking mod_sftp rootprivs)],
  },

  cap_sftp_rootrevoke_off_root_user_setstat_file_user_owner_other_group => {
    order => ++$order,
    test_class => [qw(forking mod_sftp rootprivs)],
  },

  cap_sftp_rootrevoke_off_root_user_setstat_file_group_owner_other_group => {
    order => ++$order,
    test_class => [qw(forking mod_sftp rootprivs)],
  },

  cap_sftp_rootrevoke_off_root_user_setstat_file_not_owner_other_group => {
    order => ++$order,
    test_class => [qw(forking mod_sftp rootprivs)],
  },

  cap_sftp_rootrevoke_off_root_user_setstat_file_user_owner_own_group => {
    order => ++$order,
    test_class => [qw(forking mod_sftp rootprivs)],
  },

  cap_sftp_rootrevoke_off_root_user_setstat_file_group_owner_own_group => {
    order => ++$order,
    test_class => [qw(forking mod_sftp rootprivs)],
  },

  cap_sftp_rootrevoke_off_root_user_setstat_file_not_owner_own_group => {
    order => ++$order,
    test_class => [qw(forking mod_sftp rootprivs)],
  },

  cap_sftp_rootrevoke_off_root_user_fsetstat_file_user_owner => {
    order => ++$order,
    test_class => [qw(forking mod_sftp rootprivs)],
  },

  cap_sftp_rootrevoke_off_root_user_fsetstat_file_group_owner => {
    order => ++$order,
    test_class => [qw(forking mod_sftp rootprivs)],
  },

  cap_sftp_rootrevoke_off_root_user_fsetstat_file_not_owner => {
    order => ++$order,
    test_class => [qw(forking mod_sftp rootprivs)],
  },

  cap_sftp_rootrevoke_off_root_user_userowner_config_file_user_owner => {
    order => ++$order,
    test_class => [qw(forking mod_sftp rootprivs)],
  },

  cap_sftp_rootrevoke_off_root_user_userowner_config_file_group_owner => {
    order => ++$order,
    test_class => [qw(forking mod_sftp rootprivs)],
  },

  cap_sftp_rootrevoke_off_root_user_userowner_config_file_not_owner => {
    order => ++$order,
    test_class => [qw(forking mod_sftp rootprivs)],
  },

  cap_sftp_rootrevoke_off_root_user_userowner_config_file_not_exists => {
    order => ++$order,
    test_class => [qw(forking mod_sftp rootprivs)],
  },

  cap_sftp_rootrevoke_off_root_user_userowner_config_setstat_file_user_owner_other_user => {
    order => ++$order,
    test_class => [qw(forking mod_sftp rootprivs)],
  },

  cap_sftp_rootrevoke_off_root_user_userowner_config_setstat_file_group_owner_other_user => {
    order => ++$order,
    test_class => [qw(forking mod_sftp rootprivs)],
  },

  cap_sftp_rootrevoke_off_root_user_userowner_config_setstat_file_not_owner_other_user => {
    order => ++$order,
    test_class => [qw(forking mod_sftp rootprivs)],
  },

  cap_sftp_rootrevoke_off_root_user_groupowner_config_file_user_owner => {
    order => ++$order,
    test_class => [qw(forking mod_sftp rootprivs)],
  },

  cap_sftp_rootrevoke_off_root_user_groupowner_config_file_group_owner => {
    order => ++$order,
    test_class => [qw(forking mod_sftp rootprivs)],
  },

  cap_sftp_rootrevoke_off_root_user_groupowner_config_file_not_owner => {
    order => ++$order,
    test_class => [qw(forking mod_sftp rootprivs)],
  },

  cap_sftp_rootrevoke_off_root_user_groupowner_config_file_not_exists => {
    order => ++$order,
    test_class => [qw(forking mod_sftp rootprivs)],
  },

};

sub new {
  return shift()->SUPER::new(@_);
}

sub list_tests {
  return testsuite_get_runnable_tests($TESTS);
}

sub set_up {
  my $self = shift;
  $self->SUPER::set_up(@_);

  # Make sure that mod_sftp does not complain about permissions on the hostkey
  # files.

  my $rsa_host_key = File::Spec->rel2abs('t/etc/modules/mod_sftp/ssh_host_rsa_key');
  my $dsa_host_key = File::Spec->rel2abs('t/etc/modules/mod_sftp/ssh_host_dsa_key');

  unless (chmod(0400, $rsa_host_key, $dsa_host_key)) {
    die("Can't set perms on $rsa_host_key, $dsa_host_key: $!");
  }
}

# Helper functions

sub sftp_setstat_owner {
  my $self = shift;
  my $tmpdir = $self->{tmpdir};

  my $setup = shift;
  my $path = shift;
  my $other_uid = shift;
  my $other_gid = shift;
  my $root_login = shift;
  my $root_revoke = shift;
  my $failure_expected = shift;
  $failure_expected = 0 unless defined($failure_expected);

  my $rsa_host_key = File::Spec->rel2abs('t/etc/modules/mod_sftp/ssh_host_rsa_key');
  my $dsa_host_key = File::Spec->rel2abs('t/etc/modules/mod_sftp/ssh_host_dsa_key');

  my $config = {
    PidFile => $setup->{pid_file},
    ScoreboardFile => $setup->{scoreboard_file},
    SystemLog => $setup->{log_file},
    TraceLog => $setup->{log_file},
    Trace => 'fileperms:20 ssh2:30 sftp:30',

    AuthUserFile => $setup->{auth_user_file},
    AuthGroupFile => $setup->{auth_group_file},
    AuthOrder => 'mod_auth_file.c',

    RootLogin => $root_login,
    RootRevoke => $root_revoke,

    IfModules => {
      'mod_cap.c' => {
      },

      'mod_delay.c' => {
        DelayEngine => 'off',
      },

      'mod_sftp.c' => [
        "SFTPEngine on",
        "SFTPLog $setup->{log_file}",
        "SFTPHostKey $rsa_host_key",
        "SFTPHostKey $dsa_host_key",
      ],
    },
  };

  my ($port, $config_user, $config_group) = config_write($setup->{config_file},
    $config);

  require Net::SSH2;

  # Open pipes, for use between the parent and child processes.  Specifically,
  # the child will indicate when it's done with its test by writing a message
  # to the parent.
  my ($rfh, $wfh);
  unless (pipe($rfh, $wfh)) {
    die("Can't open pipe: $!");
  }

  my $ex;

  # Ignore SIGPIPE
  local $SIG{PIPE} = sub { };

  # Fork child
  $self->handle_sigchld();
  defined(my $pid = fork()) or die("Can't fork: $!");
  if ($pid) {
    eval {
      sleep(1);

      my $ssh2 = Net::SSH2->new();
      unless ($ssh2->connect('127.0.0.1', $port)) {
        my ($err_code, $err_name, $err_str) = $ssh2->error();
        die("Can't connect to SSH2 server: [$err_name] ($err_code) $err_str");
      }

      unless ($ssh2->auth_password($setup->{user}, $setup->{passwd})) {
        my ($err_code, $err_name, $err_str) = $ssh2->error();
        die("Can't login to SSH2 server: [$err_name] ($err_code) $err_str");
      }

      my $sftp = $ssh2->sftp();
      unless ($sftp) {
        my ($err_code, $err_name, $err_str) = $ssh2->error();
        die("Can't use SFTP on SSH2 server: [$err_name] ($err_code) $err_str");
      }

      my $res = $sftp->setstat($path,
        uid => $other_uid,
        gid => $other_gid
      );
      if ($failure_expected) {
        if ($res) {
          die("SETSTAT succeeded unexpectedly");
        }

        my ($err_code, $err_name) = $sftp->error();
        my $expected = 'SSH_FX_PERMISSION_DENIED';
        $self->assert($expected eq $err_name,
          test_msg("Expected error '$expected', got '$err_name'"));

      } else {
        unless ($res) {
          my ($err_code, $err_name) = $sftp->error();
          die("Can't setstat $path: [$err_name] ($err_code)");
        }

        my $attrs = $sftp->stat($path);
        unless ($attrs) {
          my ($err_code, $err_name) = $sftp->error();
          die("Can't stat $path: [$err_name] ($err_code)");
        }

        $self->assert($attrs->{uid} == $other_uid,
          test_msg("Expected UID $other_uid, got $attrs->{uid}"));
        $self->assert($attrs->{gid} == $other_gid,
          test_msg("Expected GID $other_gid, got $attrs->{gid}"));
      }

      $sftp = undef;
      $ssh2->disconnect();
    };
    if ($@) {
      $ex = $@;
    }

    $wfh->print("done\n");
    $wfh->flush();

  } else {
    eval { server_wait($setup->{config_file}, $rfh) };
    if ($@) {
      warn($@);
      exit 1;
    }

    exit 0;
  }

  # Stop server
  server_stop($setup->{pid_file});
  $self->assert_child_ok($pid);

  test_cleanup($setup, $ex);
}

sub sftp_fsetstat {
  my $self = shift;
  my $tmpdir = $self->{tmpdir};

  my $setup = shift;
  my $path = shift;
  my $root_login = shift;
  my $root_revoke = shift;
  my $failure_expected = shift;
  $failure_expected = 0 unless defined($failure_expected);

  my $other_gid = 9876;

  my $rsa_host_key = File::Spec->rel2abs('t/etc/modules/mod_sftp/ssh_host_rsa_key');
  my $dsa_host_key = File::Spec->rel2abs('t/etc/modules/mod_sftp/ssh_host_dsa_key');

  my $config = {
    PidFile => $setup->{pid_file},
    ScoreboardFile => $setup->{scoreboard_file},
    SystemLog => $setup->{log_file},
    TraceLog => $setup->{log_file},
    Trace => 'fileperms:20 ssh2:30 sftp:30',

    AuthUserFile => $setup->{auth_user_file},
    AuthGroupFile => $setup->{auth_group_file},
    AuthOrder => 'mod_auth_file.c',

    RootLogin => $root_login,
    RootRevoke => $root_revoke,

    IfModules => {
      'mod_cap.c' => {
      },

      'mod_delay.c' => {
        DelayEngine => 'off',
      },

      'mod_sftp.c' => [
        "SFTPEngine on",
        "SFTPLog $setup->{log_file}",
        "SFTPHostKey $rsa_host_key",
        "SFTPHostKey $dsa_host_key",
      ],
    },
  };

  my ($port, $config_user, $config_group) = config_write($setup->{config_file},
    $config);

  require Net::SSH2;

  # Open pipes, for use between the parent and child processes.  Specifically,
  # the child will indicate when it's done with its test by writing a message
  # to the parent.
  my ($rfh, $wfh);
  unless (pipe($rfh, $wfh)) {
    die("Can't open pipe: $!");
  }

  my $ex;

  # Ignore SIGPIPE
  local $SIG{PIPE} = sub { };

  # Fork child
  $self->handle_sigchld();
  defined(my $pid = fork()) or die("Can't fork: $!");
  if ($pid) {
    eval {
      sleep(1);

      my $ssh2 = Net::SSH2->new();
      unless ($ssh2->connect('127.0.0.1', $port)) {
        my ($err_code, $err_name, $err_str) = $ssh2->error();
        die("Can't connect to SSH2 server: [$err_name] ($err_code) $err_str");
      }

      unless ($ssh2->auth_password($setup->{user}, $setup->{passwd})) {
        my ($err_code, $err_name, $err_str) = $ssh2->error();
        die("Can't login to SSH2 server: [$err_name] ($err_code) $err_str");
      }

      my $sftp = $ssh2->sftp();
      unless ($sftp) {
        my ($err_code, $err_name, $err_str) = $ssh2->error();
        die("Can't use SFTP on SSH2 server: [$err_name] ($err_code) $err_str");
      }

      my $fh = $sftp->open($path, O_RDONLY);
      unless ($fh) {
        my ($err_code, $err_name) = $sftp->error();
        die("Can't open $path: [$err_name] ($err_code)");
      }

      my $res = $fh->setstat(gid => $other_gid);
      if ($failure_expected) {
        if ($res) {
          die("SETSTAT succeeded unexpectedly");
        }

        my ($err_code, $err_name) = $sftp->error();
        my $expected = 'SSH_FX_PERMISSION_DENIED';
        $self->assert($expected eq $err_name,
          test_msg("Expected error '$expected', got '$err_name'"));

      } else {
        unless ($res) {
          my ($err_code, $err_name) = $sftp->error();
          die("Can't fsetstat $path: [$err_name] ($err_code)");
        }

        my $attrs = $sftp->stat($path);
        unless ($attrs) {
          my ($err_code, $err_name) = $sftp->error();
          die("Can't stat $path: [$err_name] ($err_code)");
        }

        $self->assert($attrs->{gid} == $other_gid,
          test_msg("Expected GID $other_gid, got $attrs->{gid}"));
      }

      $fh = undef;
      $sftp = undef;
      $ssh2->disconnect();
    };
    if ($@) {
      $ex = $@;
    }

    $wfh->print("done\n");
    $wfh->flush();

  } else {
    eval { server_wait($setup->{config_file}, $rfh) };
    if ($@) {
      warn($@);
      exit 1;
    }

    exit 0;
  }

  # Stop server
  server_stop($setup->{pid_file});
  $self->assert_child_ok($pid);

  test_cleanup($setup, $ex);
}

sub sftp_userowner_setstat_owner {
  my $self = shift;
  my $tmpdir = $self->{tmpdir};

  my $setup = shift;
  my $path = shift;
  my $other_user = shift;
  my $other_uid = shift;
  my $other_gid = shift;
  my $root_login = shift;
  my $root_revoke = shift;

  my $failure_expected = shift;
  $failure_expected = 0 unless defined($failure_expected);

  my $rsa_host_key = File::Spec->rel2abs('t/etc/modules/mod_sftp/ssh_host_rsa_key');
  my $dsa_host_key = File::Spec->rel2abs('t/etc/modules/mod_sftp/ssh_host_dsa_key');

  my $config = {
    PidFile => $setup->{pid_file},
    ScoreboardFile => $setup->{scoreboard_file},
    SystemLog => $setup->{log_file},
    TraceLog => $setup->{log_file},
    Trace => 'fileperms:20 ssh2:30 sftp:30',

    AuthUserFile => $setup->{auth_user_file},
    AuthGroupFile => $setup->{auth_group_file},
    AuthOrder => 'mod_auth_file.c',

    RootLogin => $root_login,
    RootRevoke => $root_revoke,

    IfModules => {
      'mod_cap.c' => {
      },

      'mod_delay.c' => {
        DelayEngine => 'off',
      },

      'mod_sftp.c' => [
        "SFTPEngine on",
        "SFTPLog $setup->{log_file}",
        "SFTPHostKey $rsa_host_key",
        "SFTPHostKey $dsa_host_key",
      ],
    },
  };

  my ($port, $config_user, $config_group) = config_write($setup->{config_file},
    $config);

  if (open(my $fh, ">> $setup->{config_file}")) {
    print $fh <<EOC;
<Directory $tmpdir>
  UserOwner $other_user
</Directory>
EOC
    unless (close($fh)) {
      die("Can't write $setup->{config_file}: $!");
    }

  } else {
    die("Can't open $setup->{config_file}: $!");
  }

  require Net::SSH2;

  # Open pipes, for use between the parent and child processes.  Specifically,
  # the child will indicate when it's done with its test by writing a message
  # to the parent.
  my ($rfh, $wfh);
  unless (pipe($rfh, $wfh)) {
    die("Can't open pipe: $!");
  }

  my $ex;

  # Ignore SIGPIPE
  local $SIG{PIPE} = sub { };

  # Fork child
  $self->handle_sigchld();
  defined(my $pid = fork()) or die("Can't fork: $!");
  if ($pid) {
    eval {
      sleep(1);

      my $ssh2 = Net::SSH2->new();
      unless ($ssh2->connect('127.0.0.1', $port)) {
        my ($err_code, $err_name, $err_str) = $ssh2->error();
        die("Can't connect to SSH2 server: [$err_name] ($err_code) $err_str");
      }

      unless ($ssh2->auth_password($setup->{user}, $setup->{passwd})) {
        my ($err_code, $err_name, $err_str) = $ssh2->error();
        die("Can't login to SSH2 server: [$err_name] ($err_code) $err_str");
      }

      my $sftp = $ssh2->sftp();
      unless ($sftp) {
        my ($err_code, $err_name, $err_str) = $ssh2->error();
        die("Can't use SFTP on SSH2 server: [$err_name] ($err_code) $err_str");
      }

      my $res = $sftp->setstat($path,
        uid => $other_uid,
        gid => $other_gid
      );
      unless ($res) {
        my ($err_code, $err_name) = $sftp->error();
        die("Can't setstat $path: [$err_name] ($err_code)");
      }

      my $attrs = $sftp->stat($path);
      unless ($attrs) {
        my ($err_code, $err_name) = $sftp->error();
        die("Can't stat $path: [$err_name] ($err_code)");
      }

      $self->assert($attrs->{uid} == $other_uid,
        test_msg("Expected UID $other_uid, got $attrs->{uid}"));
      $self->assert($attrs->{gid} == $other_gid,
        test_msg("Expected GID $other_gid, got $attrs->{gid}"));

      $sftp = undef;
      $ssh2->disconnect();
    };
    if ($@) {
      $ex = $@;
    }

    $wfh->print("done\n");
    $wfh->flush();

  } else {
    eval { server_wait($setup->{config_file}, $rfh) };
    if ($@) {
      warn($@);
      exit 1;
    }

    exit 0;
  }

  # Stop server
  server_stop($setup->{pid_file});
  $self->assert_child_ok($pid);

  # Note that we do NOT do the test cleanup here; we need to leave the
  # working directory there, for the caller to do post-session
  # checks/assertions.

  return $setup;
}

sub sftp_userowner_upload {
  my $self = shift;
  my $tmpdir = $self->{tmpdir};

  my $setup = shift;
  my $path = shift;
  my $other_user = shift;
  my $root_login = shift;
  my $root_revoke = shift;
  my $allow_overwrite = shift;

  my $failure_expected = shift;
  $failure_expected = 0 unless defined($failure_expected);

  my $rsa_host_key = File::Spec->rel2abs('t/etc/modules/mod_sftp/ssh_host_rsa_key');
  my $dsa_host_key = File::Spec->rel2abs('t/etc/modules/mod_sftp/ssh_host_dsa_key');

  my $config = {
    PidFile => $setup->{pid_file},
    ScoreboardFile => $setup->{scoreboard_file},
    SystemLog => $setup->{log_file},
    TraceLog => $setup->{log_file},
    Trace => 'fileperms:20 ssh2:30 sftp:30',

    AuthUserFile => $setup->{auth_user_file},
    AuthGroupFile => $setup->{auth_group_file},
    AuthOrder => 'mod_auth_file.c',

    AllowOverwrite => $allow_overwrite,
    RootLogin => $root_login,
    RootRevoke => $root_revoke,

    IfModules => {
      'mod_cap.c' => {
      },

      'mod_delay.c' => {
        DelayEngine => 'off',
      },

      'mod_sftp.c' => [
        "SFTPEngine on",
        "SFTPLog $setup->{log_file}",
        "SFTPHostKey $rsa_host_key",
        "SFTPHostKey $dsa_host_key",
      ],
    },
  };

  my ($port, $config_user, $config_group) = config_write($setup->{config_file},
    $config);

  if (open(my $fh, ">> $setup->{config_file}")) {
    print $fh <<EOC;
<Directory $tmpdir>
  UserOwner $other_user
</Directory>
EOC
    unless (close($fh)) {
      die("Can't write $setup->{config_file}: $!");
    }

  } else {
    die("Can't open $setup->{config_file}: $!");
  }

  require Net::SSH2;

  # Open pipes, for use between the parent and child processes.  Specifically,
  # the child will indicate when it's done with its test by writing a message
  # to the parent.
  my ($rfh, $wfh);
  unless (pipe($rfh, $wfh)) {
    die("Can't open pipe: $!");
  }

  my $ex;

  # Ignore SIGPIPE
  local $SIG{PIPE} = sub { };

  # Fork child
  $self->handle_sigchld();
  defined(my $pid = fork()) or die("Can't fork: $!");
  if ($pid) {
    eval {
      sleep(1);

      my $ssh2 = Net::SSH2->new();
      unless ($ssh2->connect('127.0.0.1', $port)) {
        my ($err_code, $err_name, $err_str) = $ssh2->error();
        die("Can't connect to SSH2 server: [$err_name] ($err_code) $err_str");
      }

      unless ($ssh2->auth_password($setup->{user}, $setup->{passwd})) {
        my ($err_code, $err_name, $err_str) = $ssh2->error();
        die("Can't login to SSH2 server: [$err_name] ($err_code) $err_str");
      }

      my $sftp = $ssh2->sftp();
      unless ($sftp) {
        my ($err_code, $err_name, $err_str) = $ssh2->error();
        die("Can't use SFTP on SSH2 server: [$err_name] ($err_code) $err_str");
      }

      my $open_flags = O_WRONLY;
      if ($allow_overwrite =~ /(false|no|off)/i) {
        # No existing file; we need to create it.
        $open_flags |= O_CREAT;
      }

      my $fh = $sftp->open($path, $open_flags);
      if ($failure_expected) {
        if ($fh) {
          die("SFTP OPEN $path succeeded unexpectedly");
        }

        my ($err_code, $err_name) = $sftp->error();
        my $expected = 'SSH_FX_PERMISSION_DENIED';
        $self->assert($expected eq $err_name,
          test_msg("Expected error '$expected', got '$err_name'"));
      }

      unless ($fh) {
        my ($err_code, $err_name) = $sftp->error();
        die("Can't open $path: [$err_name] ($err_code)");
      }

      print $fh "Hello, World!\n";

      $fh = undef;
      $sftp = undef;
      $ssh2->disconnect();
    };
    if ($@) {
      $ex = $@;
    }

    $wfh->print("done\n");
    $wfh->flush();

  } else {
    eval { server_wait($setup->{config_file}, $rfh) };
    if ($@) {
      warn($@);
      exit 1;
    }

    exit 0;
  }

  # Stop server
  server_stop($setup->{pid_file});
  $self->assert_child_ok($pid);

  # Note that we do NOT do the test cleanup here; we need to leave the
  # working directory there, for the caller to do post-session
  # checks/assertions.

  return $setup;
}

sub sftp_groupowner_upload {
  my $self = shift;
  my $tmpdir = $self->{tmpdir};

  my $setup = shift;
  my $path = shift;
  my $other_group = shift;
  my $root_login = shift;
  my $root_revoke = shift;
  my $allow_overwrite = shift;

  my $failure_expected = shift;
  $failure_expected = 0 unless defined($failure_expected);

  my $rsa_host_key = File::Spec->rel2abs('t/etc/modules/mod_sftp/ssh_host_rsa_key');
  my $dsa_host_key = File::Spec->rel2abs('t/etc/modules/mod_sftp/ssh_host_dsa_key');

  my $config = {
    PidFile => $setup->{pid_file},
    ScoreboardFile => $setup->{scoreboard_file},
    SystemLog => $setup->{log_file},
    TraceLog => $setup->{log_file},
    Trace => 'fileperms:20 ssh2:30 sftp:30',

    AuthUserFile => $setup->{auth_user_file},
    AuthGroupFile => $setup->{auth_group_file},
    AuthOrder => 'mod_auth_file.c',

    AllowOverwrite => $allow_overwrite,
    RootLogin => $root_login,
    RootRevoke => $root_revoke,

    IfModules => {
      'mod_cap.c' => {
      },

      'mod_delay.c' => {
        DelayEngine => 'off',
      },

      'mod_sftp.c' => [
        "SFTPEngine on",
        "SFTPLog $setup->{log_file}",
        "SFTPHostKey $rsa_host_key",
        "SFTPHostKey $dsa_host_key",
      ],
    },
  };

  my ($port, $config_user, $config_group) = config_write($setup->{config_file},
    $config);

  if (open(my $fh, ">> $setup->{config_file}")) {
    print $fh <<EOC;
<Directory $tmpdir>
  GroupOwner $other_group
</Directory>
EOC
    unless (close($fh)) {
      die("Can't write $setup->{config_file}: $!");
    }

  } else {
    die("Can't open $setup->{config_file}: $!");
  }

  require Net::SSH2;

  # Open pipes, for use between the parent and child processes.  Specifically,
  # the child will indicate when it's done with its test by writing a message
  # to the parent.
  my ($rfh, $wfh);
  unless (pipe($rfh, $wfh)) {
    die("Can't open pipe: $!");
  }

  my $ex;

  # Ignore SIGPIPE
  local $SIG{PIPE} = sub { };

  # Fork child
  $self->handle_sigchld();
  defined(my $pid = fork()) or die("Can't fork: $!");
  if ($pid) {
    eval {
      sleep(1);

      my $ssh2 = Net::SSH2->new();
      unless ($ssh2->connect('127.0.0.1', $port)) {
        my ($err_code, $err_name, $err_str) = $ssh2->error();
        die("Can't connect to SSH2 server: [$err_name] ($err_code) $err_str");
      }

      unless ($ssh2->auth_password($setup->{user}, $setup->{passwd})) {
        my ($err_code, $err_name, $err_str) = $ssh2->error();
        die("Can't login to SSH2 server: [$err_name] ($err_code) $err_str");
      }

      my $sftp = $ssh2->sftp();
      unless ($sftp) {
        my ($err_code, $err_name, $err_str) = $ssh2->error();
        die("Can't use SFTP on SSH2 server: [$err_name] ($err_code) $err_str");
      }

      my $open_flags = O_WRONLY;
      if ($allow_overwrite =~ /(false|no|off)/i) {
        # No existing file; we need to create it.
        $open_flags |= O_CREAT;
      }

      my $fh = $sftp->open($path, $open_flags);
      if ($failure_expected) {
        if ($fh) {
          die("SFTP OPEN $path succeeded unexpectedly");
        }

        my ($err_code, $err_name) = $sftp->error();
        my $expected = 'SSH_FX_PERMISSION_DENIED';
        $self->assert($expected eq $err_name,
          test_msg("Expected error '$expected', got '$err_name'"));
      }

      unless ($fh) {
        my ($err_code, $err_name) = $sftp->error();
        die("Can't open $path: [$err_name] ($err_code)");
      }

      print $fh "Hello, World!\n";

      $fh = undef;
      $sftp = undef;
      $ssh2->disconnect();
    };
    if ($@) {
      $ex = $@;
    }

    $wfh->print("done\n");
    $wfh->flush();

  } else {
    eval { server_wait($setup->{config_file}, $rfh) };
    if ($@) {
      warn($@);
      exit 1;
    }

    exit 0;
  }

  # Stop server
  server_stop($setup->{pid_file});
  $self->assert_child_ok($pid);

  # Note that we do NOT do the test cleanup here; we need to leave the
  # working directory there, for the caller to do post-session
  # checks/assertions.

  return $setup;
}

# Test cases

sub cap_sftp_setreuid_eagain_bug3923 {
  my $self = shift;
  my $tmpdir = $self->{tmpdir};
  my $setup = test_setup($tmpdir, 'cap');

  my $rsa_host_key = File::Spec->rel2abs('t/etc/modules/mod_sftp/ssh_host_rsa_key');
  my $dsa_host_key = File::Spec->rel2abs('t/etc/modules/mod_sftp/ssh_host_dsa_key');

  my $test_file = File::Spec->rel2abs("$tmpdir/test.txt");

  my $config = {
    PidFile => $setup->{pid_file},
    ScoreboardFile => $setup->{scoreboard_file},
    SystemLog => $setup->{log_file},
    TraceLog => $setup->{log_file},
    Trace => 'DEFAULT:10 ssh2:20 sftp:20',

    AuthUserFile => $setup->{auth_user_file},
    AuthGroupFile => $setup->{auth_group_file},
    AuthOrder => 'mod_auth_file.c',

    IfModules => {
      'mod_delay.c' => {
        DelayEngine => 'off',
      },

      'mod_sftp.c' => [
        "SFTPEngine on",
        "SFTPLog $setup->{log_file}",
        "SFTPHostKey $rsa_host_key",
        "SFTPHostKey $dsa_host_key",
      ],
    },
  };

  my ($port, $config_user, $config_group) = config_write($setup->{config_file},
    $config);

  require Net::SSH2;

  # Open pipes, for use between the parent and child processes.  Specifically,
  # the child will indicate when it's done with its test by writing a message
  # to the parent.
  my ($rfh, $wfh);
  unless (pipe($rfh, $wfh)) {
    die("Can't open pipe: $!");
  }

  my $ex;

  # Ignore SIGPIPE
  local $SIG{PIPE} = sub { };

  # Fork child
  $self->handle_sigchld();
  defined(my $pid = fork()) or die("Can't fork: $!");
  if ($pid) {
    eval {
      sleep(1);

      my $ssh2 = Net::SSH2->new();
      unless ($ssh2->connect('127.0.0.1', $port)) {
        my ($err_code, $err_name, $err_str) = $ssh2->error();
        die("Can't connect to SSH2 server: [$err_name] ($err_code) $err_str");
      }

      unless ($ssh2->auth_password($setup->{user}, $setup->{passwd})) {
        my ($err_code, $err_name, $err_str) = $ssh2->error();
        die("Can't login to SSH2 server: [$err_name] ($err_code) $err_str");
      }

      my $sftp = $ssh2->sftp();
      unless ($sftp) {
        my ($err_code, $err_name, $err_str) = $ssh2->error();
        die("Can't use SFTP on SSH2 server: [$err_name] ($err_code) $err_str");
      }

      my $fh = $sftp->open('test.txt', O_WRONLY|O_CREAT|O_TRUNC, 0644);
      unless ($fh) {
        my ($err_code, $err_name) = $sftp->error();
        die("Can't open test.txt: [$err_name] ($err_code)");
      }

      my $buf = "Hello, World!\n";
      print $fh $buf;

      # To issue the FXP_CLOSE, we have to explicitly destroy the filehandle
      $fh = undef;

      $sftp = undef;
      $ssh2->disconnect();

      $self->assert(-f $test_file,
        test_msg("File $test_file does not exist as expected"));

      my $owning_uid = (stat($test_file))[4];
      my $owning_gid = (stat($test_file))[5];

      $self->assert($owning_uid == $setup->{uid},
        test_msg("Expected owner UID $setup->{uid}, got $owning_uid"));
      $self->assert($owning_gid == $setup->{gid},
        test_msg("Expected owner GID $setup->{gid}, got $owning_gid"));
    };
    if ($@) {
      $ex = $@;
    }

    $wfh->print("done\n");
    $wfh->flush();

  } else {
    eval { server_wait($setup->{config_file}, $rfh) };
    if ($@) {
      warn($@);
      exit 1;
    }

    exit 0;
  }

  # Stop server
  server_stop($setup->{pid_file});
  $self->assert_child_ok($pid);

  test_cleanup($setup, $ex);
}

sub cap_sftp_rootrevoke_off_nonroot_user_setstat_file_user_owner_other_user {
  my $self = shift;
  my $tmpdir = $self->{tmpdir};
  my $setup = test_setup($tmpdir, 'cap');

  my $test_file = File::Spec->rel2abs("$tmpdir/test.dat");
  if (open(my $fh, "> $test_file")) {
    close($fh);

  } else {
    die("Can't open $test_file: $!");
  }

  my $file_uid = $setup->{uid};
  my $file_gid = $setup->{gid};

  if ($< == 0) {
    unless (chown($file_uid, $file_gid, $test_file)) {
      die("Can't set owner of $test_file to $file_uid/$file_gid: $!");
    }
  }

  my $other_uid = 9876;
  my $root_login = 'off';
  my $root_revoke = 'off';
  sftp_setstat_owner($self, $setup, $test_file, $other_uid, $file_gid,
    $root_login, $root_revoke, 1);
}

sub cap_sftp_rootrevoke_off_nonroot_user_setstat_file_group_owner_other_user {
  my $self = shift;
  my $tmpdir = $self->{tmpdir};
  my $setup = test_setup($tmpdir, 'cap');

  my $test_file = File::Spec->rel2abs("$tmpdir/test.dat");
  if (open(my $fh, "> $test_file")) {
    close($fh);

  } else {
    die("Can't open $test_file: $!");
  }

  # This GID matches what setup uses, resulting in a file owned by the GID of
  # the logged-in user.
  my $file_uid = 100;
  my $file_gid = $setup->{gid};

  if ($< == 0) {
    unless (chown($file_uid, $file_gid, $test_file)) {
      die("Can't set owner of $test_file to $file_uid/$file_gid: $!");
    }
  }

  my $other_uid = 9876;
  my $root_login = 'off';
  my $root_revoke = 'off';
  sftp_setstat_owner($self, $setup, $test_file, $other_uid, $file_gid,
    $root_login, $root_revoke, 1);
}

sub cap_sftp_rootrevoke_off_nonroot_user_setstat_file_not_owner_other_user {
  my $self = shift;
  my $tmpdir = $self->{tmpdir};
  my $setup = test_setup($tmpdir, 'cap');

  my $test_file = File::Spec->rel2abs("$tmpdir/test.dat");
  if (open(my $fh, "> $test_file")) {
    close($fh);

  } else {
    die("Can't open $test_file: $!");
  }

  # These IDs do not match what setup uses, resulting in a file owned by
  # UID/GIDs other than that of the logged-in user.
  my $file_uid = 100;
  my $file_gid = 100;

  if ($< == 0) {
    unless (chown($file_uid, $file_gid, $test_file)) {
      die("Can't set owner of $test_file to $file_uid/$file_gid: $!");
    }
  }

  my $other_uid = 9876;
  my $root_login = 'off';
  my $root_revoke = 'off';
  sftp_setstat_owner($self, $setup, $test_file, $other_uid, $file_gid,
    $root_login, $root_revoke, 1);
}

sub cap_sftp_rootrevoke_off_nonroot_user_setstat_file_user_owner_other_group {
  my $self = shift;
  my $tmpdir = $self->{tmpdir};
  my $setup = test_setup($tmpdir, 'cap');

  my $test_file = File::Spec->rel2abs("$tmpdir/test.dat");
  if (open(my $fh, "> $test_file")) {
    close($fh);

  } else {
    die("Can't open $test_file: $!");
  }

  my $file_uid = $setup->{uid};
  my $file_gid = $setup->{gid};

  if ($< == 0) {
    unless (chown($file_uid, $file_gid, $test_file)) {
      die("Can't set owner of $test_file to $file_uid/$file_gid: $!");
    }
  }

  my $other_gid = 9876;
  my $root_login = 'off';
  my $root_revoke = 'off';
  sftp_setstat_owner($self, $setup, $test_file, $file_uid, $other_gid,
    $root_login, $root_revoke, 1);
}

sub cap_sftp_rootrevoke_off_nonroot_user_setstat_file_group_owner_other_group {
  my $self = shift;
  my $tmpdir = $self->{tmpdir};
  my $setup = test_setup($tmpdir, 'cap');

  my $test_file = File::Spec->rel2abs("$tmpdir/test.dat");
  if (open(my $fh, "> $test_file")) {
    close($fh);

  } else {
    die("Can't open $test_file: $!");
  }

  # This GID matches what setup uses, resulting in a file owned by the GID of
  # the logged-in user.
  my $file_uid = 100;
  my $file_gid = $setup->{gid};

  if ($< == 0) {
    unless (chown($file_uid, $file_gid, $test_file)) {
      die("Can't set owner of $test_file to $file_uid/$file_gid: $!");
    }
  }

  my $other_gid = 9876;
  my $root_login = 'off';
  my $root_revoke = 'off';
  sftp_setstat_owner($self, $setup, $test_file, $file_uid, $other_gid,
    $root_login, $root_revoke, 1);
}

sub cap_sftp_rootrevoke_off_nonroot_user_setstat_file_not_owner_other_group {
  my $self = shift;
  my $tmpdir = $self->{tmpdir};
  my $setup = test_setup($tmpdir, 'cap');

  my $test_file = File::Spec->rel2abs("$tmpdir/test.dat");
  if (open(my $fh, "> $test_file")) {
    close($fh);

  } else {
    die("Can't open $test_file: $!");
  }

  # These IDs do not match what setup uses, resulting in a file owned by
  # UID/GIDs other than that of the logged-in user.
  my $file_uid = 100;
  my $file_gid = 100;

  if ($< == 0) {
    unless (chown($file_uid, $file_gid, $test_file)) {
      die("Can't set owner of $test_file to $file_uid/$file_gid: $!");
    }
  }

  my $other_gid = 9876;
  my $root_login = 'off';
  my $root_revoke = 'off';
  sftp_setstat_owner($self, $setup, $test_file, $file_uid, $other_gid,
    $root_login, $root_revoke, 1);
}

sub cap_sftp_rootrevoke_off_nonroot_user_setstat_file_user_owner_own_group {
  my $self = shift;
  my $tmpdir = $self->{tmpdir};
  my $setup = test_setup($tmpdir, 'cap');

  my $own_gid = 777;
  auth_group_write($setup->{auth_group_file}, 'other', $own_gid,
    $setup->{user});

  my $test_file = File::Spec->rel2abs("$tmpdir/test.dat");
  if (open(my $fh, "> $test_file")) {
    close($fh);

  } else {
    die("Can't open $test_file: $!");
  }

  my $file_uid = $setup->{uid};
  my $file_gid = $setup->{gid};

  if ($< == 0) {
    unless (chown($file_uid, $file_gid, $test_file)) {
      die("Can't set owner of $test_file to $file_uid/$file_gid: $!");
    }
  }

  my $root_login = 'off';
  my $root_revoke = 'off';
  sftp_setstat_owner($self, $setup, $test_file, $file_uid, $own_gid,
    $root_login, $root_revoke);
}

sub cap_sftp_rootrevoke_off_nonroot_user_setstat_file_group_owner_own_group {
  my $self = shift;
  my $tmpdir = $self->{tmpdir};
  my $setup = test_setup($tmpdir, 'cap');

  my $own_gid = 777;
  auth_group_write($setup->{auth_group_file}, 'other', $own_gid,
    $setup->{user});

  my $test_file = File::Spec->rel2abs("$tmpdir/test.dat");
  if (open(my $fh, "> $test_file")) {
    close($fh);

  } else {
    die("Can't open $test_file: $!");
  }

  # This GID matches what setup uses, resulting in a file owned by the GID of
  # the logged-in user.
  my $file_uid = 100;
  my $file_gid = $setup->{gid};

  if ($< == 0) {
    unless (chown($file_uid, $file_gid, $test_file)) {
      die("Can't set owner of $test_file to $file_uid/$file_gid: $!");
    }
  }

  my $root_login = 'off';
  my $root_revoke = 'off';
  sftp_setstat_owner($self, $setup, $test_file, $file_uid, $own_gid,
    $root_login, $root_revoke, 1);
}

sub cap_sftp_rootrevoke_off_nonroot_user_setstat_file_not_owner_own_group {
  my $self = shift;
  my $tmpdir = $self->{tmpdir};
  my $setup = test_setup($tmpdir, 'cap');

  my $own_gid = 777;
  auth_group_write($setup->{auth_group_file}, 'other', $own_gid,
    $setup->{user});

  my $test_file = File::Spec->rel2abs("$tmpdir/test.dat");
  if (open(my $fh, "> $test_file")) {
    close($fh);

  } else {
    die("Can't open $test_file: $!");
  }

  # These IDs do not match what setup uses, resulting in a file owned by
  # UID/GIDs other than that of the logged-in user.
  my $file_uid = 100;
  my $file_gid = 100;

  if ($< == 0) {
    unless (chown($file_uid, $file_gid, $test_file)) {
      die("Can't set owner of $test_file to $file_uid/$file_gid: $!");
    }
  }

  my $root_login = 'off';
  my $root_revoke = 'off';
  sftp_setstat_owner($self, $setup, $test_file, $file_uid, $own_gid,
    $root_login, $root_revoke, 1);
}

sub cap_sftp_rootrevoke_off_nonroot_user_fsetstat_file_user_owner {
  my $self = shift;
  my $tmpdir = $self->{tmpdir};
  my $setup = test_setup($tmpdir, 'cap');

  my $test_file = File::Spec->rel2abs("$tmpdir/test.dat");
  if (open(my $fh, "> $test_file")) {
    close($fh);

  } else {
    die("Can't open $test_file: $!");
  }

  my $file_uid = $setup->{uid};
  my $file_gid = $setup->{gid};

  if ($< == 0) {
    unless (chown($file_uid, $file_gid, $test_file)) {
      die("Can't set owner of $test_file to $file_uid/$file_gid: $!");
    }
  }

  my $root_login = 'off';
  my $root_revoke = 'off';
  sftp_fsetstat($self, $setup, $test_file, $root_login, $root_revoke, 1);
}

sub cap_sftp_rootrevoke_off_nonroot_user_fsetstat_file_group_owner {
  my $self = shift;
  my $tmpdir = $self->{tmpdir};
  my $setup = test_setup($tmpdir, 'cap');

  my $test_file = File::Spec->rel2abs("$tmpdir/test.dat");
  if (open(my $fh, "> $test_file")) {
    close($fh);

  } else {
    die("Can't open $test_file: $!");
  }

  # This GID matches what setup uses, resulting in a file owned by the GID of
  # the logged-in user.
  my $file_uid = 100;
  my $file_gid = $setup->{gid};

  if ($< == 0) {
    unless (chown($file_uid, $file_gid, $test_file)) {
      die("Can't set owner of $test_file to $file_uid/$file_gid: $!");
    }
  }

  my $root_login = 'off';
  my $root_revoke = 'off';
  sftp_fsetstat($self, $setup, $test_file, $root_login, $root_revoke, 1);
}

sub cap_sftp_rootrevoke_off_nonroot_user_fsetstat_file_not_owner {
  my $self = shift;
  my $tmpdir = $self->{tmpdir};
  my $setup = test_setup($tmpdir, 'cap');

  my $test_file = File::Spec->rel2abs("$tmpdir/test.dat");
  if (open(my $fh, "> $test_file")) {
    close($fh);

  } else {
    die("Can't open $test_file: $!");
  }

  # These IDs do not match what setup uses, resulting in a file owned by
  # UID/GIDs other than that of the logged-in user.
  my $file_uid = 100;
  my $file_gid = 100;

  if ($< == 0) {
    unless (chown($file_uid, $file_gid, $test_file)) {
      die("Can't set owner of $test_file to $file_uid/$file_gid: $!");
    }
  }

  my $root_login = 'off';
  my $root_revoke = 'off';
  sftp_fsetstat($self, $setup, $test_file, $root_login, $root_revoke, 1);
}

sub cap_sftp_rootrevoke_off_nonroot_user_userowner_config_file_user_owner {
  my $self = shift;
  my $tmpdir = $self->{tmpdir};
  my $setup = test_setup($tmpdir, 'cap');

  my $other_user = 'wu-ftpd';
  my $other_id = 6789;
  
  auth_user_write($setup->{auth_user_file}, $other_user, 'FooBarBaz',
    $other_id, $other_id, '/tmp', '/bin/bash');
  auth_group_write($setup->{auth_group_file}, 'other', $other_id, $other_user);

  my $test_file = File::Spec->rel2abs("$tmpdir/test.dat");
  if (open(my $fh, "> $test_file")) {
    close($fh);

  } else {
    die("Can't open $test_file: $!");
  }

  my $file_uid = $setup->{uid};
  my $file_gid = $setup->{gid};

  if ($< == 0) {
    unless (chown($file_uid, $file_gid, $test_file)) {
      die("Can't set owner of $test_file to $file_uid/$file_gid: $!");
    }
  }

  my $ex;

  eval {
    my $root_login = 'off';
    my $root_revoke = 'off';

    # We have an existing file, thus need AllowOverwrite on.
    my $allow_overwrite = 'on';

    sftp_userowner_upload($self, $setup, $test_file, $other_user,
      $root_login, $root_revoke, $allow_overwrite);

    my $owning_uid = (stat($test_file))[4];
    $self->assert($other_id == $owning_uid,
      test_msg("Expected UID $other_id, got $owning_uid"));

    if (open(my $fh, "< $setup->{log_file}")) {
      my $ok = 0;

      while (my $line = <$fh>) {
        chomp($line);

        if ($ENV{TEST_VERBOSE}) {
          print STDERR "# $line\n";
        }

        # We expect to see this, even though RootRevoke is off, because
        # the logged-in user is the file owner.
        if ($line =~ /root chown\(.*? successful/) {
          $ok = 1;
          last;
        }
      }

      close($fh);
      $self->assert($ok, test_msg("Did not see expected SFTPLog message"));

    } else {
      die("Can't read $setup->{log_file}: $!");
    }
  };
  if ($@) {
    $ex = $@ unless $ex;
  }

  test_cleanup($setup, $ex);
}

sub cap_sftp_rootrevoke_off_nonroot_user_userowner_config_file_group_owner {
  my $self = shift;
  my $tmpdir = $self->{tmpdir};
  my $setup = test_setup($tmpdir, 'cap');

  my $other_user = 'wu-ftpd';
  my $other_id = 6789;
  
  auth_user_write($setup->{auth_user_file}, $other_user, 'FooBarBaz',
    $other_id, $other_id, '/tmp', '/bin/bash');
  auth_group_write($setup->{auth_group_file}, 'other', $other_id, $other_user);

  my $test_file = File::Spec->rel2abs("$tmpdir/test.dat");
  if (open(my $fh, "> $test_file")) {
    close($fh);

  } else {
    die("Can't open $test_file: $!");
  }

  my $file_uid = 100;
  my $file_gid = $setup->{gid};

  if ($< == 0) {
    unless (chown($file_uid, $file_gid, $test_file)) {
      die("Can't set owner of $test_file to $file_uid/$file_gid: $!");
    }
  }

  my $ex;

  # Interestingly, in this situation we do NOT see the UserOwner's UID here,
  # and the upload fails with "Permission denied", because the logged-in user
  # cannot open the file.

  eval {
    my $root_login = 'off';
    my $root_revoke = 'off';

    # We have an existing file, thus need AllowOverwrite on.
    my $allow_overwrite = 'on';

    sftp_userowner_upload($self, $setup, $test_file, $other_user,
      $root_login, $root_revoke, $allow_overwrite, 1);

    my $owning_uid = (stat($test_file))[4];
    $self->assert($file_uid == $owning_uid,
      test_msg("Expected UID $file_uid, got $owning_uid"));
  };
  if ($@) {
    $ex = $@ unless $ex;
  }

  test_cleanup($setup, $ex);
}

sub cap_sftp_rootrevoke_off_nonroot_user_userowner_config_file_not_owner {
  my $self = shift;
  my $tmpdir = $self->{tmpdir};
  my $setup = test_setup($tmpdir, 'cap');

  my $other_user = 'wu-ftpd';
  my $other_id = 6789;
  
  auth_user_write($setup->{auth_user_file}, $other_user, 'FooBarBaz',
    $other_id, $other_id, '/tmp', '/bin/bash');
  auth_group_write($setup->{auth_group_file}, 'other', $other_id, $other_user);

  my $test_file = File::Spec->rel2abs("$tmpdir/test.dat");
  if (open(my $fh, "> $test_file")) {
    close($fh);

  } else {
    die("Can't open $test_file: $!");
  }

  my $file_uid = 100;
  my $file_gid = 100;

  if ($< == 0) {
    unless (chown($file_uid, $file_gid, $test_file)) {
      die("Can't set owner of $test_file to $file_uid/$file_gid: $!");
    }
  }

  my $ex;

  eval {
    my $root_login = 'off';
    my $root_revoke = 'off';

    # We have an existing file, thus need AllowOverwrite on.
    my $allow_overwrite = 'on';

    sftp_userowner_upload($self, $setup, $test_file, $other_user,
      $root_login, $root_revoke, $allow_overwrite, 1);

    my $owning_uid = (stat($test_file))[4];
    $self->assert($file_uid == $owning_uid,
      test_msg("Expected UID $file_uid, got $owning_uid"));
  };
  if ($@) {
    $ex = $@ unless $ex;
  }

  test_cleanup($setup, $ex);
}

sub cap_sftp_rootrevoke_off_nonroot_user_userowner_config_file_not_exists {
  my $self = shift;
  my $tmpdir = $self->{tmpdir};
  my $setup = test_setup($tmpdir, 'cap');

  my $other_user = 'wu-ftpd';
  my $other_id = 6789;
  
  auth_user_write($setup->{auth_user_file}, $other_user, 'FooBarBaz',
    $other_id, $other_id, '/tmp', '/bin/bash');
  auth_group_write($setup->{auth_group_file}, 'other', $other_id, $other_user);

  my $test_file = File::Spec->rel2abs("$tmpdir/test.dat");

  my $ex;

  eval {
    my $root_login = 'off';
    my $root_revoke = 'off';

    # We do not have an existing file, thus no need for AllowOverwrite.
    my $allow_overwrite = 'off';

    sftp_userowner_upload($self, $setup, $test_file, $other_user,
      $root_login, $root_revoke, $allow_overwrite);

    my $owning_uid = (stat($test_file))[4];
    $self->assert($other_id == $owning_uid,
      test_msg("Expected UID $other_id, got $owning_uid"));

    if (open(my $fh, "< $setup->{log_file}")) {
      my $ok = 0;

      while (my $line = <$fh>) {
        chomp($line);

        if ($ENV{TEST_VERBOSE}) {
          print STDERR "# $line\n";
        }

        # We expect to see this because, even though RootRevoke is off,
        # mod_cap is retaining CAP_CHOWN due to the UserOwner config.
        if ($line =~ /root chown\(.*? successful/) {
          $ok = 1;
          last;
        }
      }

      close($fh);
      $self->assert($ok, test_msg("Did not see expected SFTPLog message"));

    } else {
      die("Can't read $setup->{log_file}: $!");
    }
  };
  if ($@) {
    $ex = $@ unless $ex;
  }

  test_cleanup($setup, $ex);
}

sub cap_sftp_rootrevoke_off_nonroot_user_userowner_config_setstat_file_user_owner_other_user {
  my $self = shift;
  my $tmpdir = $self->{tmpdir};
  my $setup = test_setup($tmpdir, 'cap');

  my $other_user = 'wu-ftpd';
  my $other_id = 6789;

  auth_user_write($setup->{auth_user_file}, $other_user, 'FooBarBaz',
    $other_id, $other_id, '/tmp', '/bin/bash');
  auth_group_write($setup->{auth_group_file}, 'other', $other_id, $other_user);

  my $test_file = File::Spec->rel2abs("$tmpdir/test.dat");
  if (open(my $fh, "> $test_file")) {
    close($fh);

  } else {
    die("Can't open $test_file: $!");
  }

  my $file_uid = $setup->{uid};
  my $file_gid = $setup->{gid};

  if ($< == 0) {
    unless (chown($file_uid, $file_gid, $test_file)) {
      die("Can't set owner of $test_file to $file_uid/$file_gid: $!");
    }
  }

  my $ex;

  eval {
    my $other_uid = 5432;
    my $root_login = 'off';
    my $root_revoke = 'off';

    sftp_userowner_setstat_owner($self, $setup, $test_file, $other_user,
      $other_uid, $file_gid, $root_login, $root_revoke, 1);

    my $owning_uid = (stat($test_file))[4];
    $self->assert($file_uid == $owning_uid,
      test_msg("Expected UID $file_uid, got $owning_uid"));
  };
  if ($@) {
    $ex = $@ unless $ex;
  }

  test_cleanup($setup, $ex);
}

sub cap_sftp_rootrevoke_off_nonroot_user_userowner_config_setstat_file_group_owner_other_user {
  my $self = shift;
  my $tmpdir = $self->{tmpdir};
  my $setup = test_setup($tmpdir, 'cap');

  my $other_user = 'wu-ftpd';
  my $other_id = 6789;

  auth_user_write($setup->{auth_user_file}, $other_user, 'FooBarBaz',
    $other_id, $other_id, '/tmp', '/bin/bash');
  auth_group_write($setup->{auth_group_file}, 'other', $other_id, $other_user);

  my $test_file = File::Spec->rel2abs("$tmpdir/test.dat");
  if (open(my $fh, "> $test_file")) {
    close($fh);

  } else {
    die("Can't open $test_file: $!");
  }

  my $file_uid = 100;
  my $file_gid = $setup->{gid};

  if ($< == 0) {
    unless (chown($file_uid, $file_gid, $test_file)) {
      die("Can't set owner of $test_file to $file_uid/$file_gid: $!");
    }
  }

  my $ex;

  eval {
    my $other_uid = 5432;
    my $root_login = 'off';
    my $root_revoke = 'off';

    sftp_userowner_setstat_owner($self, $setup, $test_file, $other_user,
      $other_uid, $file_gid, $root_login, $root_revoke, 1);

    my $owning_uid = (stat($test_file))[4];
    $self->assert($file_uid == $owning_uid,
      test_msg("Expected UID $file_uid, got $owning_uid"));
  };
  if ($@) {
    $ex = $@ unless $ex;
  }

  test_cleanup($setup, $ex);
}

sub cap_sftp_rootrevoke_off_nonroot_user_userowner_config_setstat_file_not_owner_other_user {
  my $self = shift;
  my $tmpdir = $self->{tmpdir};
  my $setup = test_setup($tmpdir, 'cap');

  my $other_user = 'wu-ftpd';
  my $other_id = 6789;

  auth_user_write($setup->{auth_user_file}, $other_user, 'FooBarBaz',
    $other_id, $other_id, '/tmp', '/bin/bash');
  auth_group_write($setup->{auth_group_file}, 'other', $other_id, $other_user);

  my $test_file = File::Spec->rel2abs("$tmpdir/test.dat");
  if (open(my $fh, "> $test_file")) {
    close($fh);

  } else {
    die("Can't open $test_file: $!");
  }

  my $file_uid = 100;
  my $file_gid = 100;

  if ($< == 0) {
    unless (chown($file_uid, $file_gid, $test_file)) {
      die("Can't set owner of $test_file to $file_uid/$file_gid: $!");
    }
  }

  my $ex;

  eval {
    my $other_uid = 5432;
    my $root_login = 'off';
    my $root_revoke = 'off';

    sftp_userowner_setstat_owner($self, $setup, $test_file, $other_user,
      $other_uid, $file_gid, $root_login, $root_revoke, 1);

    my $owning_uid = (stat($test_file))[4];
    $self->assert($file_uid == $owning_uid,
      test_msg("Expected UID $file_uid, got $owning_uid"));
  };
  if ($@) {
    $ex = $@ unless $ex;
  }

  test_cleanup($setup, $ex);
}

sub cap_sftp_rootrevoke_off_nonroot_user_groupowner_config_file_user_owner {
  my $self = shift;
  my $tmpdir = $self->{tmpdir};
  my $setup = test_setup($tmpdir, 'cap');

  my $other_group = 'wu-ftpd';
  my $other_gid = 6789;
  
  auth_group_write($setup->{auth_group_file}, $other_group, $other_gid);

  my $test_file = File::Spec->rel2abs("$tmpdir/test.dat");
  if (open(my $fh, "> $test_file")) {
    close($fh);

  } else {
    die("Can't open $test_file: $!");
  }

  my $file_uid = $setup->{uid};
  my $file_gid = $setup->{gid};

  if ($< == 0) {
    unless (chown($file_uid, $file_gid, $test_file)) {
      die("Can't set owner of $test_file to $file_uid/$file_gid: $!");
    }
  }

  my $ex;

  eval {
    my $root_login = 'off';
    my $root_revoke = 'off';

    # We have an existing file, thus need AllowOverwrite on.
    my $allow_overwrite = 'on';

    sftp_groupowner_upload($self, $setup, $test_file, $other_group,
      $root_login, $root_revoke, $allow_overwrite);

    my $owning_gid = (stat($test_file))[5];
    $self->assert($other_gid == $owning_gid,
      test_msg("Expected GID $other_gid, got $owning_gid"));

    if (open(my $fh, "< $setup->{log_file}")) {
      my $ok = 0;

      while (my $line = <$fh>) {
        chomp($line);

        if ($ENV{TEST_VERBOSE}) {
          print STDERR "# $line\n";
        }

        # We expect to see this because mod_cap sets CAP_CHOWN.
        if ($line =~ /root chown\(.*? successful/) {
          $ok = 1;
          last;
        }
      }

      close($fh);
      $self->assert($ok, test_msg("Did not see expected SFTPLog message"));

    } else {
      die("Can't read $setup->{log_file}: $!");
    }
  };
  if ($@) {
    $ex = $@ unless $ex;
  }

  test_cleanup($setup, $ex);
}

sub cap_sftp_rootrevoke_off_nonroot_user_groupowner_config_file_group_owner {
  my $self = shift;
  my $tmpdir = $self->{tmpdir};
  my $setup = test_setup($tmpdir, 'cap');

  my $other_group = 'wu-ftpd';
  my $other_gid = 6789;
  
  auth_group_write($setup->{auth_group_file}, $other_group, $other_gid);

  my $test_file = File::Spec->rel2abs("$tmpdir/test.dat");
  if (open(my $fh, "> $test_file")) {
    close($fh);

  } else {
    die("Can't open $test_file: $!");
  }

  my $file_uid = 100;
  my $file_gid = $setup->{gid};

  if ($< == 0) {
    unless (chown($file_uid, $file_gid, $test_file)) {
      die("Can't set owner of $test_file to $file_uid/$file_gid: $!");
    }
  }

  my $ex;

  # Interestingly, in this situation we do NOT see the GroupOwner's GID here,
  # and the upload fails with "Permission denied", because the logged-in user
  # cannot open the file.

  eval {
    my $root_login = 'off';
    my $root_revoke = 'off';

    # We have an existing file, thus need AllowOverwrite on.
    my $allow_overwrite = 'on';

    sftp_groupowner_upload($self, $setup, $test_file, $other_group,
      $root_login, $root_revoke, $allow_overwrite, 1);

    my $owning_gid = (stat($test_file))[5];
    $self->assert($setup->{gid} == $owning_gid,
      test_msg("Expected GID $file_gid, got $owning_gid"));
  };
  if ($@) {
    $ex = $@ unless $ex;
  }

  test_cleanup($setup, $ex);
}

sub cap_sftp_rootrevoke_off_nonroot_user_groupowner_config_file_not_owner {
  my $self = shift;
  my $tmpdir = $self->{tmpdir};
  my $setup = test_setup($tmpdir, 'cap');

  my $other_group = 'wu-ftpd';
  my $other_gid = 6789;
  
  auth_group_write($setup->{auth_group_file}, $other_group, $other_gid);

  my $test_file = File::Spec->rel2abs("$tmpdir/test.dat");
  if (open(my $fh, "> $test_file")) {
    close($fh);

  } else {
    die("Can't open $test_file: $!");
  }

  my $file_uid = 100;
  my $file_gid = 100;

  if ($< == 0) {
    unless (chown($file_uid, $file_gid, $test_file)) {
      die("Can't set owner of $test_file to $file_uid/$file_gid: $!");
    }
  }

  my $ex;

  eval {
    my $root_login = 'off';
    my $root_revoke = 'off';

    # We have an existing file, thus need AllowOverwrite on.
    my $allow_overwrite = 'on';

    sftp_groupowner_upload($self, $setup, $test_file, $other_group,
      $root_login, $root_revoke, $allow_overwrite, 1);

    my $owning_gid = (stat($test_file))[5];
    $self->assert($file_gid == $owning_gid,
      test_msg("Expected GID $file_gid, got $owning_gid"));
  };
  if ($@) {
    $ex = $@ unless $ex;
  }

  test_cleanup($setup, $ex);
}

sub cap_sftp_rootrevoke_off_nonroot_user_groupowner_config_file_not_exists {
  my $self = shift;
  my $tmpdir = $self->{tmpdir};
  my $setup = test_setup($tmpdir, 'cap');

  my $other_group = 'wu-ftpd';
  my $other_gid = 6789;
  
  auth_group_write($setup->{auth_group_file}, $other_group, $other_gid);

  my $test_file = File::Spec->rel2abs("$tmpdir/test.dat");

  my $ex;

  eval {
    my $root_login = 'off';
    my $root_revoke = 'off';

    # We do not have an existing file, thus no need for AllowOverwrite.
    my $allow_overwrite = 'off';

    sftp_groupowner_upload($self, $setup, $test_file, $other_group,
      $root_login, $root_revoke, $allow_overwrite);

    my $owning_gid = (stat($test_file))[5];
    $self->assert($other_gid == $owning_gid,
      test_msg("Expected GID $other_gid, got $owning_gid"));

    if (open(my $fh, "< $setup->{log_file}")) {
      my $ok = 0;

      while (my $line = <$fh>) {
        chomp($line);

        if ($ENV{TEST_VERBOSE}) {
          print STDERR "# $line\n";
        }

        # We expect to see this because mod_cap sets CAP_CHOWN.
        if ($line =~ /root chown\(.*? successful/) {
          $ok = 1;
          last;
        }
      }

      close($fh);
      $self->assert($ok, test_msg("Did not see expected SFTPLog message"));

    } else {
      die("Can't read $setup->{log_file}: $!");
    }
  };
  if ($@) {
    $ex = $@ unless $ex;
  }

  test_cleanup($setup, $ex);
}

sub cap_sftp_rootrevoke_off_root_user_setstat_file_user_owner_other_user {
  my $self = shift;
  my $tmpdir = $self->{tmpdir};

  my $user = 'proftpd';
  my $passwd = 'test';
  my $group = 'ftpd';
  my $uid = 0;
  my $gid = 0;
  my $setup = test_setup($tmpdir, 'cap', $user, $passwd, $group, $uid, $gid);

  my $test_file = File::Spec->rel2abs("$tmpdir/test.dat");
  if (open(my $fh, "> $test_file")) {
    close($fh);

  } else {
    die("Can't open $test_file: $!");
  }

  my $file_uid = $setup->{uid};
  my $file_gid = $setup->{gid};

  if ($< == 0) {
    unless (chown($file_uid, $file_gid, $test_file)) {
      die("Can't set owner of $test_file to $file_uid/$file_gid: $!");
    }
  }

  my $other_uid = 9876;
  my $root_login = 'on';
  my $root_revoke = 'off';

  # Even with "RootRevoke off", we expect this to fail because CAP_CHOWN is
  # not added by default by mod_cap.
  sftp_setstat_owner($self, $setup, $test_file, $other_uid, $file_gid,
    $root_login, $root_revoke, 1);
}

sub cap_sftp_rootrevoke_off_root_user_setstat_file_group_owner_other_user {
  my $self = shift;
  my $tmpdir = $self->{tmpdir};

  my $user = 'proftpd';
  my $passwd = 'test';
  my $group = 'ftpd';
  my $uid = 0;
  my $gid = 0;
  my $setup = test_setup($tmpdir, 'cap', $user, $passwd, $group, $uid, $gid);

  my $test_file = File::Spec->rel2abs("$tmpdir/test.dat");
  if (open(my $fh, "> $test_file")) {
    close($fh);

  } else {
    die("Can't open $test_file: $!");
  }

  # This GID matches what setup uses, resulting in a file owned by the GID of
  # the logged-in user.
  my $file_uid = 100;
  my $file_gid = $setup->{gid};

  if ($< == 0) {
    unless (chown($file_uid, $file_gid, $test_file)) {
      die("Can't set owner of $test_file to $file_uid/$file_gid: $!");
    }
  }

  my $other_uid = 9876;
  my $root_login = 'on';
  my $root_revoke = 'off';

  # Even with "RootRevoke off", we expect this to fail because CAP_CHOWN is
  # not added by default by mod_cap.
  sftp_setstat_owner($self, $setup, $test_file, $other_uid, $file_gid,
    $root_login, $root_revoke, 1);
}

sub cap_sftp_rootrevoke_off_root_user_setstat_file_not_owner_other_user {
  my $self = shift;
  my $tmpdir = $self->{tmpdir};

  my $user = 'proftpd';
  my $passwd = 'test';
  my $group = 'ftpd';
  my $uid = 0;
  my $gid = 0;
  my $setup = test_setup($tmpdir, 'cap', $user, $passwd, $group, $uid, $gid);

  my $test_file = File::Spec->rel2abs("$tmpdir/test.dat");
  if (open(my $fh, "> $test_file")) {
    close($fh);

  } else {
    die("Can't open $test_file: $!");
  }

  # These IDs do not match what setup uses, resulting in a file owned by
  # UID/GIDs other than that of the logged-in user.
  my $file_uid = 100;
  my $file_gid = 100;

  if ($< == 0) {
    unless (chown($file_uid, $file_gid, $test_file)) {
      die("Can't set owner of $test_file to $file_uid/$file_gid: $!");
    }
  }

  my $other_uid = 9876;
  my $root_login = 'on';
  my $root_revoke = 'off';

  # Even with "RootRevoke off", we expect this to fail because CAP_CHOWN is
  # not added by default by mod_cap.
  sftp_setstat_owner($self, $setup, $test_file, $other_uid, $file_gid,
    $root_login, $root_revoke, 1);
}

sub cap_sftp_rootrevoke_off_root_user_setstat_file_user_owner_other_group {
  my $self = shift;
  my $tmpdir = $self->{tmpdir};

  my $user = 'proftpd';
  my $passwd = 'test';
  my $group = 'ftpd';
  my $uid = 0;
  my $gid = 0;
  my $setup = test_setup($tmpdir, 'cap', $user, $passwd, $group, $uid, $gid);

  my $test_file = File::Spec->rel2abs("$tmpdir/test.dat");
  if (open(my $fh, "> $test_file")) {
    close($fh);

  } else {
    die("Can't open $test_file: $!");
  }

  my $file_uid = $setup->{uid};
  my $file_gid = $setup->{gid};

  if ($< == 0) {
    unless (chown($file_uid, $file_gid, $test_file)) {
      die("Can't set owner of $test_file to $file_uid/$file_gid: $!");
    }
  }

  my $other_gid = 9876;
  my $root_login = 'on';
  my $root_revoke = 'off';

  # Even with "RootRevoke off", we expect this to fail because CAP_CHOWN is
  # not added by default by mod_cap.
  sftp_setstat_owner($self, $setup, $test_file, $file_uid, $other_gid,
    $root_login, $root_revoke, 1);
}

sub cap_sftp_rootrevoke_off_root_user_setstat_file_group_owner_other_group {
  my $self = shift;
  my $tmpdir = $self->{tmpdir};

  my $user = 'proftpd';
  my $passwd = 'test';
  my $group = 'ftpd';
  my $uid = 0;
  my $gid = 0;
  my $setup = test_setup($tmpdir, 'cap', $user, $passwd, $group, $uid, $gid);

  my $test_file = File::Spec->rel2abs("$tmpdir/test.dat");
  if (open(my $fh, "> $test_file")) {
    close($fh);

  } else {
    die("Can't open $test_file: $!");
  }

  # This GID matches what setup uses, resulting in a file owned by the GID of
  # the logged-in user.
  my $file_uid = 100;
  my $file_gid = $setup->{gid};

  if ($< == 0) {
    unless (chown($file_uid, $file_gid, $test_file)) {
      die("Can't set owner of $test_file to $file_uid/$file_gid: $!");
    }
  }

  my $other_gid = 9876;
  my $root_login = 'on';
  my $root_revoke = 'off';

  # Even with "RootRevoke off", we expect this to fail because CAP_CHOWN is
  # not added by default by mod_cap.
  sftp_setstat_owner($self, $setup, $test_file, $file_uid, $other_gid,
    $root_login, $root_revoke, 1);
}

sub cap_sftp_rootrevoke_off_root_user_setstat_file_not_owner_other_group {
  my $self = shift;
  my $tmpdir = $self->{tmpdir};

  my $user = 'proftpd';
  my $passwd = 'test';
  my $group = 'ftpd';
  my $uid = 0;
  my $gid = 0;
  my $setup = test_setup($tmpdir, 'cap', $user, $passwd, $group, $uid, $gid);

  my $test_file = File::Spec->rel2abs("$tmpdir/test.dat");
  if (open(my $fh, "> $test_file")) {
    close($fh);

  } else {
    die("Can't open $test_file: $!");
  }

  # These IDs do not match what setup uses, resulting in a file owned by
  # UID/GIDs other than that of the logged-in user.
  my $file_uid = 100;
  my $file_gid = 100;

  if ($< == 0) {
    unless (chown($file_uid, $file_gid, $test_file)) {
      die("Can't set owner of $test_file to $file_uid/$file_gid: $!");
    }
  }

  my $other_gid = 9876;
  my $root_login = 'on';
  my $root_revoke = 'off';

  # Even with "RootRevoke off", we expect this to fail because CAP_CHOWN is
  # not added by default by mod_cap.
  sftp_setstat_owner($self, $setup, $test_file, $file_uid, $other_gid,
    $root_login, $root_revoke, 1);
}

sub cap_sftp_rootrevoke_off_root_user_setstat_file_user_owner_own_group {
  my $self = shift;
  my $tmpdir = $self->{tmpdir};

  my $user = 'proftpd';
  my $passwd = 'test';
  my $group = 'ftpd';
  my $uid = 0;
  my $gid = 0;
  my $setup = test_setup($tmpdir, 'cap', $user, $passwd, $group, $uid, $gid);

  my $own_gid = 777;
  auth_group_write($setup->{auth_group_file}, 'other', $own_gid,
    $setup->{user});

  my $test_file = File::Spec->rel2abs("$tmpdir/test.dat");
  if (open(my $fh, "> $test_file")) {
    close($fh);

  } else {
    die("Can't open $test_file: $!");
  }

  my $file_uid = $setup->{uid};
  my $file_gid = $setup->{gid};

  if ($< == 0) {
    unless (chown($file_uid, $file_gid, $test_file)) {
      die("Can't set owner of $test_file to $file_uid/$file_gid: $!");
    }
  }

  my $root_login = 'on';
  my $root_revoke = 'off';
  sftp_setstat_owner($self, $setup, $test_file, $file_uid, $own_gid,
    $root_login, $root_revoke);
}

sub cap_sftp_rootrevoke_off_root_user_setstat_file_group_owner_own_group {
  my $self = shift;
  my $tmpdir = $self->{tmpdir};

  my $user = 'proftpd';
  my $passwd = 'test';
  my $group = 'ftpd';
  my $uid = 0;
  my $gid = 0;
  my $setup = test_setup($tmpdir, 'cap', $user, $passwd, $group, $uid, $gid);

  my $own_gid = 777;
  auth_group_write($setup->{auth_group_file}, 'other', $own_gid,
    $setup->{user});

  my $test_file = File::Spec->rel2abs("$tmpdir/test.dat");
  if (open(my $fh, "> $test_file")) {
    close($fh);

  } else {
    die("Can't open $test_file: $!");
  }

  # This GID matches what setup uses, resulting in a file owned by the GID of
  # the logged-in user.
  my $file_uid = 100;
  my $file_gid = $setup->{gid};

  if ($< == 0) {
    unless (chown($file_uid, $file_gid, $test_file)) {
      die("Can't set owner of $test_file to $file_uid/$file_gid: $!");
    }
  }

  my $root_login = 'on';
  my $root_revoke = 'off';

  # Even with "RootRevoke off", we expect this to fail because CAP_CHOWN is
  # not added by default by mod_cap.
  sftp_setstat_owner($self, $setup, $test_file, $file_uid, $own_gid,
    $root_login, $root_revoke, 1);
}

sub cap_sftp_rootrevoke_off_root_user_setstat_file_not_owner_own_group {
  my $self = shift;
  my $tmpdir = $self->{tmpdir};

  my $user = 'proftpd';
  my $passwd = 'test';
  my $group = 'ftpd';
  my $uid = 0;
  my $gid = 0;
  my $setup = test_setup($tmpdir, 'cap', $user, $passwd, $group, $uid, $gid);

  my $own_gid = 777;
  auth_group_write($setup->{auth_group_file}, 'other', $own_gid,
    $setup->{user});

  my $test_file = File::Spec->rel2abs("$tmpdir/test.dat");
  if (open(my $fh, "> $test_file")) {
    close($fh);

  } else {
    die("Can't open $test_file: $!");
  }

  # These IDs do not match what setup uses, resulting in a file owned by
  # UID/GIDs other than that of the logged-in user.
  my $file_uid = 100;
  my $file_gid = 100;

  if ($< == 0) {
    unless (chown($file_uid, $file_gid, $test_file)) {
      die("Can't set owner of $test_file to $file_uid/$file_gid: $!");
    }
  }

  my $root_login = 'on';
  my $root_revoke = 'off';

  # Even with "RootRevoke off", we expect this to fail because CAP_CHOWN is
  # not added by default by mod_cap.
  sftp_setstat_owner($self, $setup, $test_file, $file_uid, $own_gid,
    $root_login, $root_revoke, 1);
}

sub cap_sftp_rootrevoke_off_root_user_fsetstat_file_user_owner {
  my $self = shift;
  my $tmpdir = $self->{tmpdir};

  my $user = 'proftpd';
  my $passwd = 'test';
  my $group = 'ftpd';
  my $uid = 0;
  my $gid = 0;
  my $setup = test_setup($tmpdir, 'cap', $user, $passwd, $group, $uid, $gid);

  my $test_file = File::Spec->rel2abs("$tmpdir/test.dat");
  if (open(my $fh, "> $test_file")) {
    close($fh);

  } else {
    die("Can't open $test_file: $!");
  }

  my $file_uid = $setup->{uid};
  my $file_gid = $setup->{gid};

  if ($< == 0) {
    unless (chown($file_uid, $file_gid, $test_file)) {
      die("Can't set owner of $test_file to $file_uid/$file_gid: $!");
    }
  }

  my $root_login = 'on';
  my $root_revoke = 'off';

  # Even with "RootRevoke off", we expect this to fail because CAP_CHOWN is
  # not added by default by mod_cap.
  sftp_fsetstat($self, $setup, $test_file, $root_login, $root_revoke, 1);
}

sub cap_sftp_rootrevoke_off_root_user_fsetstat_file_group_owner {
  my $self = shift;
  my $tmpdir = $self->{tmpdir};

  my $user = 'proftpd';
  my $passwd = 'test';
  my $group = 'ftpd';
  my $uid = 0;
  my $gid = 0;
  my $setup = test_setup($tmpdir, 'cap', $user, $passwd, $group, $uid, $gid);

  my $test_file = File::Spec->rel2abs("$tmpdir/test.dat");
  if (open(my $fh, "> $test_file")) {
    close($fh);

  } else {
    die("Can't open $test_file: $!");
  }

  # This GID matches what setup uses, resulting in a file owned by the GID of
  # the logged-in user.
  my $file_uid = 100;
  my $file_gid = $setup->{gid};

  if ($< == 0) {
    unless (chown($file_uid, $file_gid, $test_file)) {
      die("Can't set owner of $test_file to $file_uid/$file_gid: $!");
    }
  }

  my $root_login = 'on';
  my $root_revoke = 'off';

  # Even with "RootRevoke off", we expect this to fail because CAP_CHOWN is
  # not added by default by mod_cap.
  sftp_fsetstat($self, $setup, $test_file, $root_login, $root_revoke, 1);
}

sub cap_sftp_rootrevoke_off_root_user_fsetstat_file_not_owner {
  my $self = shift;
  my $tmpdir = $self->{tmpdir};

  my $user = 'proftpd';
  my $passwd = 'test';
  my $group = 'ftpd';
  my $uid = 0;
  my $gid = 0;
  my $setup = test_setup($tmpdir, 'cap', $user, $passwd, $group, $uid, $gid);

  my $test_file = File::Spec->rel2abs("$tmpdir/test.dat");
  if (open(my $fh, "> $test_file")) {
    close($fh);

  } else {
    die("Can't open $test_file: $!");
  }

  # These IDs do not match what setup uses, resulting in a file owned by
  # UID/GIDs other than that of the logged-in user.
  my $file_uid = 100;
  my $file_gid = 100;

  if ($< == 0) {
    unless (chown($file_uid, $file_gid, $test_file)) {
      die("Can't set owner of $test_file to $file_uid/$file_gid: $!");
    }
  }

  my $root_login = 'on';
  my $root_revoke = 'off';

  # Even with "RootRevoke off", we expect this to fail because CAP_CHOWN is
  # not added by default by mod_cap.
  sftp_fsetstat($self, $setup, $test_file, $root_login, $root_revoke, 1);
}

sub cap_sftp_rootrevoke_off_root_user_userowner_config_file_user_owner {
  my $self = shift;
  my $tmpdir = $self->{tmpdir};

  my $user = 'proftpd';
  my $passwd = 'test';
  my $group = 'ftpd';
  my $uid = 0;
  my $gid = 0;
  my $setup = test_setup($tmpdir, 'cap', $user, $passwd, $group, $uid, $gid);

  my $other_user = 'wu-ftpd';
  my $other_id = 6789;
  
  auth_user_write($setup->{auth_user_file}, $other_user, 'FooBarBaz',
    $other_id, $other_id, '/tmp', '/bin/bash');
  auth_group_write($setup->{auth_group_file}, 'other', $other_id, $other_user);

  my $test_file = File::Spec->rel2abs("$tmpdir/test.dat");
  if (open(my $fh, "> $test_file")) {
    close($fh);

  } else {
    die("Can't open $test_file: $!");
  }

  my $file_uid = $setup->{uid};
  my $file_gid = $setup->{gid};

  if ($< == 0) {
    unless (chown($file_uid, $file_gid, $test_file)) {
      die("Can't set owner of $test_file to $file_uid/$file_gid: $!");
    }
  }

  my $ex;

  eval {
    my $root_login = 'on';
    my $root_revoke = 'off';

    # We have an existing file, thus need AllowOverwrite on.
    my $allow_overwrite = 'on';

    sftp_userowner_upload($self, $setup, $test_file, $other_user,
      $root_login, $root_revoke, $allow_overwrite);

    my $owning_uid = (stat($test_file))[4];
    $self->assert($other_id == $owning_uid,
      test_msg("Expected UID $other_id, got $owning_uid"));

    if (open(my $fh, "< $setup->{log_file}")) {
      my $ok = 0;

      while (my $line = <$fh>) {
        chomp($line);

        if ($ENV{TEST_VERBOSE}) {
          print STDERR "# $line\n";
        }

        # We expect to see this because, even though RootRevoke is off,
        # the logged-in user is the file owner.
        if ($line =~ /root chown\(.*? successful/) {
          $ok = 1;
          last;
        }
      }

      close($fh);
      $self->assert($ok, test_msg("Did not see expected SFTPLog message"));

    } else {
      die("Can't read $setup->{log_file}: $!");
    }
  };
  if ($@) {
    $ex = $@ unless $ex;
  }

  test_cleanup($setup, $ex);
}

sub cap_sftp_rootrevoke_off_root_user_userowner_config_file_group_owner {
  my $self = shift;
  my $tmpdir = $self->{tmpdir};

  my $user = 'proftpd';
  my $passwd = 'test';
  my $group = 'ftpd';
  my $uid = 0;
  my $gid = 0;
  my $setup = test_setup($tmpdir, 'cap', $user, $passwd, $group, $uid, $gid);

  my $other_user = 'wu-ftpd';
  my $other_id = 6789;
  
  auth_user_write($setup->{auth_user_file}, $other_user, 'FooBarBaz',
    $other_id, $other_id, '/tmp', '/bin/bash');
  auth_group_write($setup->{auth_group_file}, 'other', $other_id, $other_user);

  my $test_file = File::Spec->rel2abs("$tmpdir/test.dat");
  if (open(my $fh, "> $test_file")) {
    close($fh);

  } else {
    die("Can't open $test_file: $!");
  }

  my $file_uid = 100;
  my $file_gid = $setup->{gid};

  if ($< == 0) {
    unless (chmod(0664, $test_file)) {
      die("Can't set perms on $test_file: $!");
    }

    unless (chown($file_uid, $file_gid, $test_file)) {
      die("Can't set owner of $test_file to $file_uid/$file_gid: $!");
    }
  }

  my $ex;

  eval {
    my $root_login = 'on';
    my $root_revoke = 'off';

    # We have an existing file, thus need AllowOverwrite on.
    my $allow_overwrite = 'on';

    # Even with "RootRevoke off", we expect this to fail because CAP_CHOWN is
    # not added by default by mod_cap.

    sftp_userowner_upload($self, $setup, $test_file, $other_user,
      $root_login, $root_revoke, $allow_overwrite, 1);

    my $owning_uid = (stat($test_file))[4];
    $self->assert($other_id == $owning_uid,
      test_msg("Expected UID $other_id, got $owning_uid"));
  };
  if ($@) {
    $ex = $@ unless $ex;
  }

  test_cleanup($setup, $ex);
}

sub cap_sftp_rootrevoke_off_root_user_userowner_config_file_not_owner {
  my $self = shift;
  my $tmpdir = $self->{tmpdir};

  my $user = 'proftpd';
  my $passwd = 'test';
  my $group = 'ftpd';
  my $uid = 0;
  my $gid = 0;
  my $setup = test_setup($tmpdir, 'cap', $user, $passwd, $group, $uid, $gid);

  my $other_user = 'wu-ftpd';
  my $other_id = 6789;
  
  auth_user_write($setup->{auth_user_file}, $other_user, 'FooBarBaz',
    $other_id, $other_id, '/tmp', '/bin/bash');
  auth_group_write($setup->{auth_group_file}, 'other', $other_id, $other_user);

  my $test_file = File::Spec->rel2abs("$tmpdir/test.dat");
  if (open(my $fh, "> $test_file")) {
    close($fh);

  } else {
    die("Can't open $test_file: $!");
  }

  my $file_uid = 100;
  my $file_gid = 100;

  if ($< == 0) {
    unless (chmod(0640, $test_file)) {
      die("Can't set perms on $test_file: $!");
    }

    unless (chown($file_uid, $file_gid, $test_file)) {
      die("Can't set owner of $test_file to $file_uid/$file_gid: $!");
    }
  }

  my $ex;

  eval {
    my $root_login = 'on';
    my $root_revoke = 'off';

    # We have an existing file, thus need AllowOverwrite on.
    my $allow_overwrite = 'on';

    sftp_userowner_upload($self, $setup, $test_file, $other_user,
      $root_login, $root_revoke, $allow_overwrite, 1);

    # If we don't have permission to even open(2) the file, then the
    # UserOwner configuration will not trigger, hence no ownership change
    # of the existing file.
    my $owning_uid = (stat($test_file))[4];
    $self->assert($file_uid == $owning_uid,
      test_msg("Expected UID $file_uid, got $owning_uid"));
  };
  if ($@) {
    $ex = $@ unless $ex;
  }

  test_cleanup($setup, $ex);
}

sub cap_sftp_rootrevoke_off_root_user_userowner_config_file_not_exists {
  my $self = shift;
  my $tmpdir = $self->{tmpdir};

  my $user = 'proftpd';
  my $passwd = 'test';
  my $group = 'ftpd';
  my $uid = 0;
  my $gid = 0;
  my $setup = test_setup($tmpdir, 'cap', $user, $passwd, $group, $uid, $gid);

  my $other_user = 'wu-ftpd';
  my $other_id = 6789;
  
  auth_user_write($setup->{auth_user_file}, $other_user, 'FooBarBaz',
    $other_id, $other_id, '/tmp', '/bin/bash');
  auth_group_write($setup->{auth_group_file}, 'other', $other_id, $other_user);

  my $test_file = File::Spec->rel2abs("$tmpdir/test.dat");

  my $ex;

  eval {
    my $root_login = 'on';
    my $root_revoke = 'off';

    # We do not have an existing file, thus no need for AllowOverwrite.
    my $allow_overwrite = 'off';

    sftp_userowner_upload($self, $setup, $test_file, $other_user,
      $root_login, $root_revoke, $allow_overwrite);

    my $owning_uid = (stat($test_file))[4];
    $self->assert($other_id == $owning_uid,
      test_msg("Expected UID $other_id, got $owning_uid"));

    if (open(my $fh, "< $setup->{log_file}")) {
      my $ok = 0;

      while (my $line = <$fh>) {
        chomp($line);

        if ($ENV{TEST_VERBOSE}) {
          print STDERR "# $line\n";
        }

        # We expect to see this because, even though RootRevoke is off,
        # mod_cap retains CAP_CHOWN for the UserOwner configuration.
        if ($line =~ /root chown\(.*? successful/) {
          $ok = 1;
          last;
        }
      }

      close($fh);
      $self->assert($ok, test_msg("Did not see expected SFTPLog message"));

    } else {
      die("Can't read $setup->{log_file}: $!");
    }
  };
  if ($@) {
    $ex = $@ unless $ex;
  }

  test_cleanup($setup, $ex);
}

sub cap_sftp_rootrevoke_off_root_user_userowner_config_setstat_file_user_owner_other_user {
  my $self = shift;
  my $tmpdir = $self->{tmpdir};

  my $user = 'proftpd';
  my $passwd = 'test';
  my $group = 'ftpd';
  my $uid = 0;
  my $gid = 0;
  my $setup = test_setup($tmpdir, 'cap', $user, $passwd, $group, $uid, $gid);

  my $other_user = 'wu-ftpd';
  my $other_id = 6789;

  auth_user_write($setup->{auth_user_file}, $other_user, 'FooBarBaz',
    $other_id, $other_id, '/tmp', '/bin/bash');
  auth_group_write($setup->{auth_group_file}, 'other', $other_id, $other_user);

  my $test_file = File::Spec->rel2abs("$tmpdir/test.dat");
  if (open(my $fh, "> $test_file")) {
    close($fh);

  } else {
    die("Can't open $test_file: $!");
  }

  my $file_uid = $setup->{uid};
  my $file_gid = $setup->{gid};

  if ($< == 0) {
    unless (chown($file_uid, $file_gid, $test_file)) {
      die("Can't set owner of $test_file to $file_uid/$file_gid: $!");
    }
  }

  my $ex;

  eval {
    my $other_uid = 5432;
    my $root_login = 'on';
    my $root_revoke = 'off';

    sftp_userowner_setstat_owner($self, $setup, $test_file, $other_user,
      $other_uid, $file_gid, $root_login, $root_revoke);

    my $owning_uid = (stat($test_file))[4];
    $self->assert($other_uid == $owning_uid,
      test_msg("Expected UID $other_uid, got $owning_uid"));
  };
  if ($@) {
    $ex = $@ unless $ex;
  }

  test_cleanup($setup, $ex);
}

sub cap_sftp_rootrevoke_off_root_user_userowner_config_setstat_file_group_owner_other_user {
  my $self = shift;
  my $tmpdir = $self->{tmpdir};

  my $user = 'proftpd';
  my $passwd = 'test';
  my $group = 'ftpd';
  my $uid = 0;
  my $gid = 0;
  my $setup = test_setup($tmpdir, 'cap', $user, $passwd, $group, $uid, $gid);

  my $other_user = 'wu-ftpd';
  my $other_id = 6789;

  auth_user_write($setup->{auth_user_file}, $other_user, 'FooBarBaz',
    $other_id, $other_id, '/tmp', '/bin/bash');
  auth_group_write($setup->{auth_group_file}, 'other', $other_id, $other_user);

  my $test_file = File::Spec->rel2abs("$tmpdir/test.dat");
  if (open(my $fh, "> $test_file")) {
    close($fh);

  } else {
    die("Can't open $test_file: $!");
  }

  my $file_uid = 100;
  my $file_gid = $setup->{gid};

  if ($< == 0) {
    unless (chown($file_uid, $file_gid, $test_file)) {
      die("Can't set owner of $test_file to $file_uid/$file_gid: $!");
    }
  }

  my $ex;

  eval {
    my $other_uid = 5432;
    my $root_login = 'on';
    my $root_revoke = 'off';

    sftp_userowner_setstat_owner($self, $setup, $test_file, $other_user,
      $other_uid, $file_gid, $root_login, $root_revoke);

    my $owning_uid = (stat($test_file))[4];
    $self->assert($other_uid == $owning_uid,
      test_msg("Expected UID $other_uid, got $owning_uid"));
  };
  if ($@) {
    $ex = $@ unless $ex;
  }

  test_cleanup($setup, $ex);
}

sub cap_sftp_rootrevoke_off_root_user_userowner_config_setstat_file_group_owner_other_user {
  my $self = shift;
  my $tmpdir = $self->{tmpdir};

  my $user = 'proftpd';
  my $passwd = 'test';
  my $group = 'ftpd';
  my $uid = 0;
  my $gid = 0;
  my $setup = test_setup($tmpdir, 'cap', $user, $passwd, $group, $uid, $gid);

  my $other_user = 'wu-ftpd';
  my $other_id = 6789;

  auth_user_write($setup->{auth_user_file}, $other_user, 'FooBarBaz',
    $other_id, $other_id, '/tmp', '/bin/bash');
  auth_group_write($setup->{auth_group_file}, 'other', $other_id, $other_user);

  my $test_file = File::Spec->rel2abs("$tmpdir/test.dat");
  if (open(my $fh, "> $test_file")) {
    close($fh);

  } else {
    die("Can't open $test_file: $!");
  }

  my $file_uid = 100;
  my $file_gid = $setup->{gid};

  if ($< == 0) {
    unless (chown($file_uid, $file_gid, $test_file)) {
      die("Can't set owner of $test_file to $file_uid/$file_gid: $!");
    }
  }

  my $ex;

  eval {
    my $other_uid = 5432;
    my $root_login = 'on';
    my $root_revoke = 'off';

    sftp_userowner_setstat_owner($self, $setup, $test_file, $other_user,
      $other_uid, $file_gid, $root_login, $root_revoke);

    my $owning_uid = (stat($test_file))[4];
    $self->assert($other_uid == $owning_uid,
      test_msg("Expected UID $other_uid, got $owning_uid"));
  };
  if ($@) {
    $ex = $@ unless $ex;
  }

  test_cleanup($setup, $ex);
}

sub cap_sftp_rootrevoke_off_root_user_userowner_config_setstat_file_not_owner_other_user {
  my $self = shift;
  my $tmpdir = $self->{tmpdir};

  my $user = 'proftpd';
  my $passwd = 'test';
  my $group = 'ftpd';
  my $uid = 0;
  my $gid = 0;
  my $setup = test_setup($tmpdir, 'cap', $user, $passwd, $group, $uid, $gid);

  my $other_user = 'wu-ftpd';
  my $other_id = 6789;

  auth_user_write($setup->{auth_user_file}, $other_user, 'FooBarBaz',
    $other_id, $other_id, '/tmp', '/bin/bash');
  auth_group_write($setup->{auth_group_file}, 'other', $other_id, $other_user);

  my $test_file = File::Spec->rel2abs("$tmpdir/test.dat");
  if (open(my $fh, "> $test_file")) {
    close($fh);

  } else {
    die("Can't open $test_file: $!");
  }

  my $file_uid = 100;
  my $file_gid = 100;

  if ($< == 0) {
    unless (chown($file_uid, $file_gid, $test_file)) {
      die("Can't set owner of $test_file to $file_uid/$file_gid: $!");
    }
  }

  my $ex;

  eval {
    my $other_uid = 5432;
    my $root_login = 'on';
    my $root_revoke = 'off';

    sftp_userowner_setstat_owner($self, $setup, $test_file, $other_user,
      $other_uid, $file_gid, $root_login, $root_revoke);

    my $owning_uid = (stat($test_file))[4];
    $self->assert($other_uid == $owning_uid,
      test_msg("Expected UID $other_uid, got $owning_uid"));
  };
  if ($@) {
    $ex = $@ unless $ex;
  }

  test_cleanup($setup, $ex);
}

sub cap_sftp_rootrevoke_off_root_user_groupowner_config_file_user_owner {
  my $self = shift;
  my $tmpdir = $self->{tmpdir};

  my $user = 'proftpd';
  my $passwd = 'test';
  my $group = 'ftpd';
  my $uid = 0;
  my $gid = 0;
  my $setup = test_setup($tmpdir, 'cap', $user, $passwd, $group, $uid, $gid);

  my $other_group = 'wu-ftpd';
  my $other_gid = 6789;
  
  auth_group_write($setup->{auth_group_file}, $other_group, $other_gid);

  my $test_file = File::Spec->rel2abs("$tmpdir/test.dat");
  if (open(my $fh, "> $test_file")) {
    close($fh);

  } else {
    die("Can't open $test_file: $!");
  }

  my $file_uid = $setup->{uid};
  my $file_gid = $setup->{gid};

  if ($< == 0) {
    unless (chown($file_uid, $file_gid, $test_file)) {
      die("Can't set owner of $test_file to $file_uid/$file_gid: $!");
    }
  }

  my $ex;

  eval {
    my $root_login = 'on';
    my $root_revoke = 'off';

    # We have an existing file, thus need AllowOverwrite on.
    my $allow_overwrite = 'on';

    sftp_groupowner_upload($self, $setup, $test_file, $other_group,
      $root_login, $root_revoke, $allow_overwrite);

    my $owning_gid = (stat($test_file))[5];
    $self->assert($other_gid == $owning_gid,
      test_msg("Expected GID $other_gid, got $owning_gid"));

    if (open(my $fh, "< $setup->{log_file}")) {
      my $ok = 0;

      while (my $line = <$fh>) {
        chomp($line);

        if ($ENV{TEST_VERBOSE}) {
          print STDERR "# $line\n";
        }

        # We expect to see this because mod_cap sets CAP_CHOWN.
        if ($line =~ /root chown\(.*? successful/) {
          $ok = 1;
          last;
        }
      }

      close($fh);
      $self->assert($ok, test_msg("Did not see expected SFTPLog message"));

    } else {
      die("Can't read $setup->{log_file}: $!");
    }
  };
  if ($@) {
    $ex = $@ unless $ex;
  }

  test_cleanup($setup, $ex);
}

sub cap_sftp_rootrevoke_off_root_user_groupowner_config_file_group_owner {
  my $self = shift;
  my $tmpdir = $self->{tmpdir};

  my $user = 'proftpd';
  my $passwd = 'test';
  my $group = 'ftpd';
  my $uid = 0;
  my $gid = 0;
  my $setup = test_setup($tmpdir, 'cap', $user, $passwd, $group, $uid, $gid);

  my $other_group = 'wu-ftpd';
  my $other_gid = 6789;
  
  auth_group_write($setup->{auth_group_file}, $other_group, $other_gid);

  my $test_file = File::Spec->rel2abs("$tmpdir/test.dat");
  if (open(my $fh, "> $test_file")) {
    close($fh);

  } else {
    die("Can't open $test_file: $!");
  }

  my $file_uid = 100;
  my $file_gid = $setup->{gid};

  if ($< == 0) {
    unless (chmod(0660, $test_file)) {
      die("Can't set perms on $test_file: $!");
    }

    unless (chown($file_uid, $file_gid, $test_file)) {
      die("Can't set owner of $test_file to $file_uid/$file_gid: $!");
    }
  }

  my $ex;

  # Interestingly, in this situation we do NOT see the GroupOwner's GID here,
  # and the upload fails with "Permission denied", because the logged-in user
  # cannot open the file.

  eval {
    my $root_login = 'on';
    my $root_revoke = 'off';

    # We have an existing file, thus need AllowOverwrite on.
    my $allow_overwrite = 'on';

    sftp_groupowner_upload($self, $setup, $test_file, $other_group,
      $root_login, $root_revoke, $allow_overwrite, 1);

    my $owning_gid = (stat($test_file))[5];
    $self->assert($other_gid == $owning_gid,
      test_msg("Expected GID $other_gid, got $owning_gid"));
  };
  if ($@) {
    $ex = $@ unless $ex;
  }

  test_cleanup($setup, $ex);
}

sub cap_sftp_rootrevoke_off_root_user_groupowner_config_file_not_owner {
  my $self = shift;
  my $tmpdir = $self->{tmpdir};

  my $user = 'proftpd';
  my $passwd = 'test';
  my $group = 'ftpd';
  my $uid = 0;
  my $gid = 0;
  my $setup = test_setup($tmpdir, 'cap', $user, $passwd, $group, $uid, $gid);

  my $other_group = 'wu-ftpd';
  my $other_gid = 6789;
  
  auth_group_write($setup->{auth_group_file}, $other_group, $other_gid);

  my $test_file = File::Spec->rel2abs("$tmpdir/test.dat");
  if (open(my $fh, "> $test_file")) {
    close($fh);

  } else {
    die("Can't open $test_file: $!");
  }

  my $file_uid = 100;
  my $file_gid = 100;

  if ($< == 0) {
    unless (chmod(0640, $test_file)) {
      die("Can't set perms on $test_file: $!");
    }

    unless (chown($file_uid, $file_gid, $test_file)) {
      die("Can't set owner of $test_file to $file_uid/$file_gid: $!");
    }
  }

  my $ex;

  eval {
    my $root_login = 'on';
    my $root_revoke = 'off';

    # We have an existing file, thus need AllowOverwrite on.
    my $allow_overwrite = 'on';

    # If we don't have permission to even open(2) the file, then the
    # GroupOwner configuration will not trigger, hence no ownership change
    # of the existing file.
    sftp_groupowner_upload($self, $setup, $test_file, $other_group,
      $root_login, $root_revoke, $allow_overwrite, 1);

    my $owning_gid = (stat($test_file))[5];
    $self->assert($file_gid == $owning_gid,
      test_msg("Expected GID $file_gid, got $owning_gid"));
  };
  if ($@) {
    $ex = $@ unless $ex;
  }

  test_cleanup($setup, $ex);
}

sub cap_sftp_rootrevoke_off_root_user_groupowner_config_file_not_exists {
  my $self = shift;
  my $tmpdir = $self->{tmpdir};

  my $user = 'proftpd';
  my $passwd = 'test';
  my $group = 'ftpd';
  my $uid = 0;
  my $gid = 0;
  my $setup = test_setup($tmpdir, 'cap', $user, $passwd, $group, $uid, $gid);

  my $other_group = 'wu-ftpd';
  my $other_gid = 6789;
  
  auth_group_write($setup->{auth_group_file}, $other_group, $other_gid);

  my $test_file = File::Spec->rel2abs("$tmpdir/test.dat");

  my $ex;

  eval {
    my $root_login = 'on';
    my $root_revoke = 'off';

    # We do not have an existing file, thus no need for AllowOverwrite.
    my $allow_overwrite = 'off';

    sftp_groupowner_upload($self, $setup, $test_file, $other_group,
      $root_login, $root_revoke, $allow_overwrite);

    my $owning_gid = (stat($test_file))[5];
    $self->assert($other_gid == $owning_gid,
      test_msg("Expected GID $other_gid, got $owning_gid"));

    if (open(my $fh, "< $setup->{log_file}")) {
      my $ok = 0;

      while (my $line = <$fh>) {
        chomp($line);

        if ($ENV{TEST_VERBOSE}) {
          print STDERR "# $line\n";
        }

        # We expect to see this because mod_cap sets CAP_CHOWN.
        if ($line =~ /root chown\(.*? successful/) {
          $ok = 1;
          last;
        }
      }

      close($fh);
      $self->assert($ok, test_msg("Did not see expected SFTPLog message"));

    } else {
      die("Can't read $setup->{log_file}: $!");
    }
  };
  if ($@) {
    $ex = $@ unless $ex;
  }

  test_cleanup($setup, $ex);
}

1;
