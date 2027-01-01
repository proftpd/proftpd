package ProFTPD::Tests::Modules::mod_cap;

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
  cap_dac_override => {
    order => ++$order,
    test_class => [qw(forking rootprivs)],
  },

  cap_set_without_chown => {
    order => ++$order,
    test_class => [qw(forking rootprivs)],
  },

  cap_default_without_setuid_issue2611 => {
    order => ++$order,
    test_class => [qw(bug forking rootprivs)],
  },

  cap_rootrevoke_off_without_setuid_issue2611 => {
    order => ++$order,
    test_class => [qw(bug forking rootprivs)],
  },

  cap_caprootrevoke_off_without_setuid_issue2611 => {
    order => ++$order,
    test_class => [qw(bug forking rootprivs)],
  },

  cap_both_rootrevoke_off_with_setuid_issue2611 => {
    order => ++$order,
    test_class => [qw(bug forking rootprivs)],
  },

  cap_both_rootrevoke_off_set_without_setuid_issue2611 => {
    order => ++$order,
    test_class => [qw(bug forking rootprivs)],
  },

  cap_set_with_setuid_issue2611 => {
    order => ++$order,
    test_class => [qw(bug forking rootprivs)],
  },

  cap_dac_override_ifuser_bug3576 => {
    order => ++$order,
    test_class => [qw(bug forking mod_ifsession rootprivs)],
  },

  cap_rootrevoke_off_bug3839 => {
    order => ++$order,
    test_class => [qw(bug forking rootprivs)],
  },

  cap_rootrevoke_default_bug3839 => {
    order => ++$order,
    test_class => [qw(bug forking rootprivs)],
  },

  cap_rootrevoke_off_nonroot_user_mff_file_user_owner_other_group => {
    order => ++$order,
    test_class => [qw(forking rootprivs)],
  },

  cap_rootrevoke_off_nonroot_user_mff_file_group_owner_other_group => {
    order => ++$order,
    test_class => [qw(forking rootprivs)],
  },

  cap_rootrevoke_off_nonroot_user_mff_file_not_owner_other_group => {
    order => ++$order,
    test_class => [qw(forking rootprivs)],
  },

  cap_rootrevoke_off_nonroot_user_mff_file_user_owner_own_group => {
    order => ++$order,
    test_class => [qw(forking rootprivs)],
  },

  cap_rootrevoke_off_nonroot_user_mff_file_group_owner_own_group => {
    order => ++$order,
    test_class => [qw(forking rootprivs)],
  },

  cap_rootrevoke_off_nonroot_user_mff_file_not_owner_own_group => {
    order => ++$order,
    test_class => [qw(forking rootprivs)],
  },

  cap_rootrevoke_off_nonroot_user_site_chgrp_file_user_owner => {
    order => ++$order,
    test_class => [qw(forking rootprivs)],
  },

  cap_rootrevoke_off_nonroot_user_site_chgrp_file_group_owner => {
    order => ++$order,
    test_class => [qw(forking rootprivs)],
  },

  cap_rootrevoke_off_nonroot_user_site_chgrp_file_not_owner => {
    order => ++$order,
    test_class => [qw(forking rootprivs)],
  },

  cap_rootrevoke_off_nonroot_user_userowner_config_file_user_owner => {
    order => ++$order,
    test_class => [qw(forking rootprivs)],
  },

  cap_rootrevoke_off_nonroot_user_userowner_config_file_group_owner => {
    order => ++$order,
    test_class => [qw(forking rootprivs)],
  },

  cap_rootrevoke_off_nonroot_user_userowner_config_file_not_owner => {
    order => ++$order,
    test_class => [qw(forking rootprivs)],
  },

  cap_rootrevoke_off_nonroot_user_userowner_config_file_not_exists => {
    order => ++$order,
    test_class => [qw(forking rootprivs)],
  },

  cap_rootrevoke_off_nonroot_user_userowner_config_mff_file_user_owner_other_group => {
    order => ++$order,
    test_class => [qw(forking rootprivs)],
  },

  cap_rootrevoke_off_nonroot_user_userowner_config_mff_file_group_owner_other_group => {
    order => ++$order,
    test_class => [qw(forking rootprivs)],
  },

  cap_rootrevoke_off_nonroot_user_userowner_config_mff_file_not_owner_other_group => {
    order => ++$order,
    test_class => [qw(forking rootprivs)],
  },

  cap_rootrevoke_off_nonroot_user_groupowner_config_file_user_owner => {
    order => ++$order,
    test_class => [qw(forking rootprivs)],
  },

  cap_rootrevoke_off_nonroot_user_groupowner_config_file_group_owner => {
    order => ++$order,
    test_class => [qw(forking rootprivs)],
  },

  cap_rootrevoke_off_nonroot_user_groupowner_config_file_not_owner => {
    order => ++$order,
    test_class => [qw(forking rootprivs)],
  },

  cap_rootrevoke_off_nonroot_user_groupowner_config_file_not_exists => {
    order => ++$order,
    test_class => [qw(forking rootprivs)],
  },

  cap_rootrevoke_off_root_user_mff_file_user_owner_other_group => {
    order => ++$order,
    test_class => [qw(forking rootprivs)],
  },

  cap_rootrevoke_off_root_user_mff_file_group_owner_other_group => {
    order => ++$order,
    test_class => [qw(forking rootprivs)],
  },

  cap_rootrevoke_off_root_user_mff_file_not_owner_other_group => {
    order => ++$order,
    test_class => [qw(forking rootprivs)],
  },

  cap_rootrevoke_off_root_user_mff_file_user_owner_own_group => {
    order => ++$order,
    test_class => [qw(forking rootprivs)],
  },

  cap_rootrevoke_off_root_user_mff_file_group_owner_own_group => {
    order => ++$order,
    test_class => [qw(forking rootprivs)],
  },

  cap_rootrevoke_off_root_user_mff_file_not_owner_own_group => {
    order => ++$order,
    test_class => [qw(forking rootprivs)],
  },

  cap_rootrevoke_off_root_user_site_chgrp_file_user_owner => {
    order => ++$order,
    test_class => [qw(forking rootprivs)],
  },

  cap_rootrevoke_off_root_user_site_chgrp_file_group_owner => {
    order => ++$order,
    test_class => [qw(forking rootprivs)],
  },

  cap_rootrevoke_off_root_user_site_chgrp_file_not_owner => {
    order => ++$order,
    test_class => [qw(forking rootprivs)],
  },

  cap_rootrevoke_off_root_user_userowner_config_file_user_owner => {
    order => ++$order,
    test_class => [qw(forking rootprivs)],
  },

  cap_rootrevoke_off_root_user_userowner_config_file_group_owner => {
    order => ++$order,
    test_class => [qw(forking rootprivs)],
  },

  cap_rootrevoke_off_root_user_userowner_config_file_not_owner => {
    order => ++$order,
    test_class => [qw(forking rootprivs)],
  },

  cap_rootrevoke_off_root_user_userowner_config_file_not_exists => {
    order => ++$order,
    test_class => [qw(forking rootprivs)],
  },

  cap_rootrevoke_off_root_user_userowner_config_mff_file_user_owner_other_group => {
    order => ++$order,
    test_class => [qw(forking rootprivs)],
  },

  cap_rootrevoke_off_root_user_userowner_config_mff_file_group_owner_other_group => {
    order => ++$order,
    test_class => [qw(forking rootprivs)],
  },

  cap_rootrevoke_off_root_user_userowner_config_mff_file_not_owner_other_group => {
    order => ++$order,
    test_class => [qw(forking rootprivs)],
  },

  cap_rootrevoke_off_root_user_groupowner_config_file_user_owner => {
    order => ++$order,
    test_class => [qw(forking rootprivs)],
  },

  cap_rootrevoke_off_root_user_groupowner_config_file_group_owner => {
    order => ++$order,
    test_class => [qw(forking rootprivs)],
  },

  cap_rootrevoke_off_root_user_groupowner_config_file_not_owner => {
    order => ++$order,
    test_class => [qw(forking rootprivs)],
  },

  cap_rootrevoke_off_root_user_groupowner_config_file_not_exists => {
    order => ++$order,
    test_class => [qw(forking rootprivs)],
  },

};

sub new {
  return shift()->SUPER::new(@_);
}

sub list_tests {
  return testsuite_get_runnable_tests($TESTS);
}

# Helper functions

sub ftp_mff_unix_group {
  my $self = shift;
  my $tmpdir = $self->{tmpdir};

  my $setup = shift;
  my $path = shift;
  my $other_gid = shift;
  my $root_login = shift;
  my $root_revoke = shift;
  my $failure_expected = shift;
  $failure_expected = 0 unless defined($failure_expected);

  my $config = {
    PidFile => $setup->{pid_file},
    ScoreboardFile => $setup->{scoreboard_file},
    SystemLog => $setup->{log_file},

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
    },
  };

  my ($port, $config_user, $config_group) = config_write($setup->{config_file},
    $config);

  # Open pipes, for use between the parent and child processes.  Specifically,
  # the child will indicate when it's done with its test by writing a message
  # to the parent.
  my ($rfh, $wfh);
  unless (pipe($rfh, $wfh)) {
    die("Can't open pipe: $!");
  }

  my $ex;

  # Fork child
  $self->handle_sigchld();
  defined(my $pid = fork()) or die("Can't fork: $!");
  if ($pid) {
    eval {
      my $client = ProFTPD::TestSuite::FTP->new('127.0.0.1', $port);
      $client->login($setup->{user}, $setup->{passwd});

      eval { $client->mff("UNIX.group=$other_gid;", $path) };
      if ($failure_expected) {
        unless ($@) {
          die("MFF UNIX.group succeeded unexpectedly");
        }

        my $resp_code = $client->response_code();
        my $resp_msg = $client->response_msg();

        my $expected = 501;
        $self->assert($expected == $resp_code,
          test_msg("Expected response code $expected, got $resp_code"));

        $expected = 'Operation not permitted';
        $self->assert(qr/$expected/, $resp_msg,
          test_msg("Expected response message '$expected', got '$resp_msg'"));

      } else {
        if ($@) {
          die("MFF UNIX.group failed unexpectedly: " .
            $client->response_code() .  " " . $client->response_msg());
        }

        my $resp_code = $client->response_code();
        my $resp_msg = $client->response_msg();

        my $expected = 213;
        $self->assert($expected == $resp_code,
          test_msg("Expected response code $expected, got $resp_code"));
      }

      $client->quit();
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

sub ftp_site_chgrp {
  my $self = shift;
  my $tmpdir = $self->{tmpdir};

  my $setup = shift;
  my $path = shift;
  my $root_login = shift;
  my $root_revoke = shift;
  my $failure_expected = shift;
  $failure_expected = 0 unless defined($failure_expected);

  my $other_gid = 9876;

  my $config = {
    PidFile => $setup->{pid_file},
    ScoreboardFile => $setup->{scoreboard_file},
    SystemLog => $setup->{log_file},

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
    },
  };

  my ($port, $config_user, $config_group) = config_write($setup->{config_file},
    $config);

  # Open pipes, for use between the parent and child processes.  Specifically,
  # the child will indicate when it's done with its test by writing a message
  # to the parent.
  my ($rfh, $wfh);
  unless (pipe($rfh, $wfh)) {
    die("Can't open pipe: $!");
  }

  my $ex;

  # Fork child
  $self->handle_sigchld();
  defined(my $pid = fork()) or die("Can't fork: $!");
  if ($pid) {
    eval {
      my $client = ProFTPD::TestSuite::FTP->new('127.0.0.1', $port);
      $client->login($setup->{user}, $setup->{passwd});

      eval { $client->site('CHGRP', $other_gid, $path) };
      if ($failure_expected) {
        unless ($@) {
          die("SITE CHGRP succeeded unexpectedly");
        }

        my $resp_code = $client->response_code();
        my $resp_msg = $client->response_msg();

        my $expected = 550;
        $self->assert($expected == $resp_code,
          test_msg("Expected response code $expected, got $resp_code"));

        $expected = 'Operation not permitted';
        $self->assert(qr/$expected/, $resp_msg,
          test_msg("Expected response message '$expected', got '$resp_msg'"));

      } else {
        if ($@) {
          die("SITE CHGRP failed unexpectedly: " . $client->response_code() .
            " " . $client->response_msg());
        }

        my $resp_code = $client->response_code();
        my $resp_msg = $client->response_msg();

        my $expected = 200;
        $self->assert($expected == $resp_code,
          test_msg("Expected response code $expected, got $resp_code"));
      }

      $client->quit();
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

sub ftp_userowner_mff_unix_group {
  my $self = shift;
  my $tmpdir = $self->{tmpdir};

  my $setup = shift;
  my $path = shift;
  my $other_user = shift;
  my $mff_gid = shift;
  my $root_login = shift;
  my $root_revoke = shift;

  my $failure_expected = shift;
  $failure_expected = 0 unless defined($failure_expected);

  my $config = {
    PidFile => $setup->{pid_file},
    ScoreboardFile => $setup->{scoreboard_file},
    SystemLog => $setup->{log_file},
    TraceLog => $setup->{log_file},
    Trace => 'fileperms:20 xfer:20',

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

  # Open pipes, for use between the parent and child processes.  Specifically,
  # the child will indicate when it's done with its test by writing a message
  # to the parent.
  my ($rfh, $wfh);
  unless (pipe($rfh, $wfh)) {
    die("Can't open pipe: $!");
  }

  my $ex;

  # Fork child
  $self->handle_sigchld();
  defined(my $pid = fork()) or die("Can't fork: $!");
  if ($pid) {
    eval {
      my $client = ProFTPD::TestSuite::FTP->new('127.0.0.1', $port);
      $client->login($setup->{user}, $setup->{passwd});

      eval { $client->mff("UNIX.group=$mff_gid;", $path) };
      if ($failure_expected) {
        unless ($@) {
          die("MFF UNIX.group succeeded unexpectedly");
        }

        my $resp_code = $client->response_code();
        my $resp_msg = $client->response_msg();

        my $expected = 501;
        $self->assert($expected == $resp_code,
          test_msg("Expected response code $expected, got $resp_code"));

        $expected = 'Operation not permitted';
        $self->assert(qr/$expected/, $resp_msg,
          test_msg("Expected response message '$expected', got '$resp_msg'"));

      } else {
        my $resp_code = $client->response_code();
        my $resp_msg = $client->response_msg();

        my $expected = 213;
        $self->assert($expected == $resp_code,
          test_msg("Expected response code $expected, got $resp_code"));
      }

      $client->quit();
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

sub ftp_userowner_upload {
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

  my $config = {
    PidFile => $setup->{pid_file},
    ScoreboardFile => $setup->{scoreboard_file},
    SystemLog => $setup->{log_file},
    TraceLog => $setup->{log_file},
    Trace => 'fileperms:20 xfer:20',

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

  # Open pipes, for use between the parent and child processes.  Specifically,
  # the child will indicate when it's done with its test by writing a message
  # to the parent.
  my ($rfh, $wfh);
  unless (pipe($rfh, $wfh)) {
    die("Can't open pipe: $!");
  }

  my $ex;

  # Fork child
  $self->handle_sigchld();
  defined(my $pid = fork()) or die("Can't fork: $!");
  if ($pid) {
    eval {
      my $client = ProFTPD::TestSuite::FTP->new('127.0.0.1', $port);
      $client->login($setup->{user}, $setup->{passwd});

      my $conn = $client->stor_raw($path);
      if ($failure_expected) {
        if ($conn) {
          die("STOR succeeded unexpectedly");
        }

        my $resp_code = $client->response_code();
        my $expected = 550;
        $self->assert($expected == $resp_code,
          test_msg("Expected response code $expected, got $resp_code"));

      } else {
        unless ($conn) {
          die("STOR failed unexpectedly: " . $client->response_code() . " " .
            $client->response_msg());
        }

        my $buf = "Hello, World!\n";
        $conn->write($buf, length($buf), 25);
        sleep(0.25);
        eval { $conn->close() };

        my $resp_code = $client->response_code();
        my $resp_msg = $client->response_msg();
        $self->assert_transfer_ok($resp_code, $resp_msg);
      }

      $client->quit();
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

sub ftp_groupowner_upload {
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

  my $config = {
    PidFile => $setup->{pid_file},
    ScoreboardFile => $setup->{scoreboard_file},
    SystemLog => $setup->{log_file},
    TraceLog => $setup->{log_file},
    Trace => 'fileperms:20 xfer:20',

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

  # Open pipes, for use between the parent and child processes.  Specifically,
  # the child will indicate when it's done with its test by writing a message
  # to the parent.
  my ($rfh, $wfh);
  unless (pipe($rfh, $wfh)) {
    die("Can't open pipe: $!");
  }

  my $ex;

  # Fork child
  $self->handle_sigchld();
  defined(my $pid = fork()) or die("Can't fork: $!");
  if ($pid) {
    eval {
      my $client = ProFTPD::TestSuite::FTP->new('127.0.0.1', $port);
      $client->login($setup->{user}, $setup->{passwd});

      my $conn = $client->stor_raw($path);
      if ($failure_expected) {
        if ($conn) {
          die("STOR succeeded unexpectedly");
        }

        my $resp_code = $client->response_code();
        my $expected = 550;
        $self->assert($expected == $resp_code,
          test_msg("Expected response code $expected, got $resp_code"));

      } else {
        unless ($conn) {
          die("STOR failed unexpectedly: " . $client->response_code() . " " .
            $client->response_msg());
        }

        my $buf = "Hello, World!\n";
        $conn->write($buf, length($buf), 25);
        sleep(0.25);
        eval { $conn->close() };

        my $resp_code = $client->response_code();
        my $resp_msg = $client->response_msg();
        $self->assert_transfer_ok($resp_code, $resp_msg);
      }

      $client->quit();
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

sub cap_dac_override {
  my $self = shift;
  my $tmpdir = $self->{tmpdir};
  my $setup = test_setup($tmpdir, 'cap');

  my $test_file = File::Spec->rel2abs("$tmpdir/test.txt");
  if (open(my $fh, "> $test_file")) {
    close($fh);

  } else {
    die("Can't open $test_file: $!");
  }

  # Make sure the test file is owned by nonroot
  if ($< == 0) {
    unless (chown($setup->{uid}, $setup->{gid}, $test_file)) {
      die("Can't chown $test_file: $!");
    }
  }

  my $config = {
    PidFile => $setup->{pid_file},
    ScoreboardFile => $setup->{scoreboard_file},
    SystemLog => $setup->{log_file},

    AuthUserFile => $setup->{auth_user_file},
    AuthGroupFile => $setup->{auth_group_file},
    AuthOrder => 'mod_auth_file.c',

    AllowOverwrite => 'on',
    RootLogin => 'on',

    IfModules => {
      'mod_cap.c' => {
        CapabilitiesSet => '+CAP_DAC_OVERRIDE',
      },

      'mod_delay.c' => {
        DelayEngine => 'off',
      },
    },
  };

  my ($port, $config_user, $config_group) = config_write($setup->{config_file},
    $config);

  # Open pipes, for use between the parent and child processes.  Specifically,
  # the child will indicate when it's done with its test by writing a message
  # to the parent.
  my ($rfh, $wfh);
  unless (pipe($rfh, $wfh)) {
    die("Can't open pipe: $!");
  }

  my $ex;

  # Fork child
  $self->handle_sigchld();
  defined(my $pid = fork()) or die("Can't fork: $!");
  if ($pid) {
    eval {
      my $client = ProFTPD::TestSuite::FTP->new('127.0.0.1', $port);
      $client->login($setup->{user}, $setup->{passwd});

      my $conn = $client->stor_raw('test.txt');
      unless ($conn) {
        die("Failed to STOR: " . $client->response_code() . " " .
          $client->response_msg());
      }
      sleep(0.25);
      eval { $conn->close() };

      my $resp_code = $client->response_code();
      my $resp_msg = $client->response_msg();
      $self->assert_transfer_ok($resp_code, $resp_msg);

      $client->quit();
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

sub cap_set_without_chown {
  my $self = shift;
  my $tmpdir = $self->{tmpdir};
  my $setup = test_setup($tmpdir, 'cap');

  my $config = {
    PidFile => $setup->{pid_file},
    ScoreboardFile => $setup->{scoreboard_file},
    SystemLog => $setup->{log_file},

    AuthUserFile => $setup->{auth_user_file},
    AuthGroupFile => $setup->{auth_group_file},
    AuthOrder => 'mod_auth_file.c',

    # The log message we expect is emitted at this level
    DebugLevel => 1,

    # By default, all capabilities are dropped after login.
    RootRevoke => 'off',

    IfModules => {
      'mod_cap.c' => {
        CapabilitiesSet => '-CAP_SETUID',
      },

      'mod_delay.c' => {
        DelayEngine => 'off',
      },
    },
  };

  my ($port, $config_user, $config_group) = config_write($setup->{config_file},
    $config);

  # Open pipes, for use between the parent and child processes.  Specifically,
  # the child will indicate when it's done with its test by writing a message
  # to the parent.
  my ($rfh, $wfh);
  unless (pipe($rfh, $wfh)) {
    die("Can't open pipe: $!");
  }

  my $ex;

  # Fork child
  $self->handle_sigchld();
  defined(my $pid = fork()) or die("Can't fork: $!");
  if ($pid) {
    eval {
      my $client = ProFTPD::TestSuite::FTP->new('127.0.0.1', $port);
      $client->login($setup->{user}, $setup->{passwd});

      $client->quit();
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

  eval {
    if (open(my $fh, "< $setup->{log_file}")) {
      my $caps;

      while (my $line = <$fh>) {
        chomp($line);

        if ($line =~ /mod_cap\/\S+: capabilities '(.*)'/) {
          $caps = $1;
          last;
        }
      }

      close($fh);

      $self->assert(defined($caps),
        test_msg("Did not see expected SystemLog message"));

      # CAP_CHOWN is not one of the default capabilities (Issue #2569).
      $self->assert($caps !~ /cap_chown/,
        test_msg("Unexpected cap_chown in capabilities '$caps'"));

    } else {
      die("Can't read $setup->{log_file}: $!");
    }
  };
  if ($@) {
    $ex = $@ unless $ex;
  }

  test_cleanup($setup, $ex);
}

# Logs in using the given extra configuration; returns the capabilities and the
# real UID of the session process, as logged by mod_cap.
sub cap_login_get_privs {
  my $self = shift;
  my $extra_config = shift;
  my $cap_config = shift;
  my $tmpdir = $self->{tmpdir};
  my $setup = test_setup($tmpdir, 'cap');

  my $config = {
    PidFile => $setup->{pid_file},
    ScoreboardFile => $setup->{scoreboard_file},
    SystemLog => $setup->{log_file},

    AuthUserFile => $setup->{auth_user_file},
    AuthGroupFile => $setup->{auth_group_file},
    AuthOrder => 'mod_auth_file.c',

    # The log messages we expect are emitted at this level
    DebugLevel => 9,

    %$extra_config,

    IfModules => {
      'mod_cap.c' => $cap_config,

      'mod_delay.c' => {
        DelayEngine => 'off',
      },
    },
  };

  my ($port, $config_user, $config_group) = config_write($setup->{config_file},
    $config);

  # Open pipes, for use between the parent and child processes.  Specifically,
  # the child will indicate when it's done with its test by writing a message
  # to the parent.
  my ($rfh, $wfh);
  unless (pipe($rfh, $wfh)) {
    die("Can't open pipe: $!");
  }

  my ($caps, $ex, $uid);

  # Fork child
  $self->handle_sigchld();
  defined(my $pid = fork()) or die("Can't fork: $!");
  if ($pid) {
    eval {
      my $client = ProFTPD::TestSuite::FTP->new('127.0.0.1', $port);
      $client->login($setup->{user}, $setup->{passwd});

      $client->quit();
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

  eval {
    if (open(my $fh, "< $setup->{log_file}")) {
      while (my $line = <$fh>) {
        chomp($line);

        if ($line =~ /mod_cap\/\S+: uid = (\d+), euid/) {
          $uid = $1;

        } elsif ($line =~ /mod_cap\/\S+: capabilities '(.*)'/) {
          $caps = $1;
          last;
        }
      }

      close($fh);

      $self->assert(defined($caps) && defined($uid),
        test_msg("Did not see expected SystemLog messages"));

    } else {
      die("Can't read $setup->{log_file}: $!");
    }
  };
  if ($@) {
    $ex = $@ unless $ex;
  }

  test_cleanup($setup, $ex);
  return ($caps, $uid);
}

sub cap_default_without_setuid_issue2611 {
  my $self = shift;

  my ($caps, $uid) = cap_login_get_privs($self, {}, {});

  $self->assert($caps !~ /cap_set[ug]id/,
    test_msg("Unexpected cap_setuid/cap_setgid in capabilities '$caps'"));
  $self->assert($uid != 0, test_msg("Unexpected real UID 0"));
}

sub cap_rootrevoke_off_without_setuid_issue2611 {
  my $self = shift;

  my ($caps, $uid) = cap_login_get_privs($self, { RootRevoke => 'off' }, {});

  $self->assert($caps !~ /cap_set[ug]id/,
    test_msg("Unexpected cap_setuid/cap_setgid in capabilities '$caps'"));
  $self->assert($uid != 0, test_msg("Unexpected real UID 0"));
}

sub cap_caprootrevoke_off_without_setuid_issue2611 {
  my $self = shift;

  my ($caps, $uid) = cap_login_get_privs($self, {}, {
    CapabilitiesRootRevoke => 'off',
  });

  $self->assert($caps !~ /cap_set[ug]id/,
    test_msg("Unexpected cap_setuid/cap_setgid in capabilities '$caps'"));
  $self->assert($uid != 0, test_msg("Unexpected real UID 0"));
}

sub cap_both_rootrevoke_off_with_setuid_issue2611 {
  my $self = shift;

  my ($caps, $uid) = cap_login_get_privs($self, { RootRevoke => 'off' }, {
    CapabilitiesRootRevoke => 'off',
  });

  $self->assert($caps =~ /cap_setuid/ && $caps =~ /cap_setgid/,
    test_msg("Expected cap_setuid, cap_setgid in capabilities '$caps'"));
  $self->assert($uid == 0, test_msg("Expected real UID 0, got $uid"));
}

sub cap_both_rootrevoke_off_set_without_setuid_issue2611 {
  my $self = shift;

  my ($caps, $uid) = cap_login_get_privs($self, { RootRevoke => 'off' }, {
    CapabilitiesRootRevoke => 'off',
    CapabilitiesSet => '-CAP_SETUID',
  });

  $self->assert($caps !~ /cap_set[ug]id/,
    test_msg("Unexpected cap_setuid/cap_setgid in capabilities '$caps'"));
  $self->assert($uid == 0, test_msg("Expected real UID 0, got $uid"));
}

sub cap_set_with_setuid_issue2611 {
  my $self = shift;

  my ($caps, $uid) = cap_login_get_privs($self, { RootRevoke => 'off' }, {
    CapabilitiesSet => '+CAP_SETUID',
  });

  $self->assert($caps =~ /cap_setuid/ && $caps =~ /cap_setgid/,
    test_msg("Expected cap_setuid, cap_setgid in capabilities '$caps'"));
  $self->assert($uid != 0, test_msg("Unexpected real UID 0"));
}

sub cap_dac_override_ifuser_bug3576 {
  my $self = shift;
  my $tmpdir = $self->{tmpdir};
  my $setup = test_setup($tmpdir, 'cap');

  my $test_file = File::Spec->rel2abs("$tmpdir/test.txt");
  if (open(my $fh, "> $test_file")) {
    close($fh);

  } else {
    die("Can't open $test_file: $!");
  }

  # Make sure the test file is owned by nonroot
  if ($< == 0) {
    unless (chown($setup->{uid}, $setup->{gid}, $test_file)) {
      die("Can't chown $test_file: $!");
    }
  }

  my $config = {
    PidFile => $setup->{pid_file},
    ScoreboardFile => $setup->{scoreboard_file},
    SystemLog => $setup->{log_file},

    AuthUserFile => $setup->{auth_user_file},
    AuthGroupFile => $setup->{auth_group_file},
    AuthOrder => 'mod_auth_file.c',

    AllowOverwrite => 'on',
    RootLogin => 'on',

    IfModules => {
      'mod_delay.c' => {
        DelayEngine => 'off',
      },
    },
  };

  my ($port, $config_user, $config_group) = config_write($setup->{config_file},
    $config);

  if (open(my $fh, ">> $setup->{config_file}")) {
    print $fh <<EOC;
<IfModule mod_cap.c>
  <IfUser $setup->{user}>
    CapabilitiesSet +CAP_DAC_OVERRIDE
  </IfUser>
</IfModule>
EOC

    unless (close($fh)) {
      die("Can't write $setup->{config_file}: $!");
    }

  } else {
    die("Can't open $setup->{config_file}: $!");
  }

  # Open pipes, for use between the parent and child processes.  Specifically,
  # the child will indicate when it's done with its test by writing a message
  # to the parent.
  my ($rfh, $wfh);
  unless (pipe($rfh, $wfh)) {
    die("Can't open pipe: $!");
  }

  my $ex;

  # Fork child
  $self->handle_sigchld();
  defined(my $pid = fork()) or die("Can't fork: $!");
  if ($pid) {
    eval {
      my $client = ProFTPD::TestSuite::FTP->new('127.0.0.1', $port);
      $client->login($setup->{user}, $setup->{passwd});

      my $conn = $client->stor_raw('test.txt');
      unless ($conn) {
        die("Failed to STOR: " . $client->response_code() . " " .
          $client->response_msg());
      }
      sleep(0.25);
      eval { $conn->close() };

      my $resp_code = $client->response_code();
      my $resp_msg = $client->response_msg();
      $self->assert_transfer_ok($resp_code, $resp_msg);

      $client->quit();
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

sub cap_rootrevoke_off_bug3839 {
  my $self = shift;
  my $tmpdir = $self->{tmpdir};
  my $setup = test_setup($tmpdir, 'cap');

  my $test_file = File::Spec->rel2abs("$tmpdir/test.txt");
  if (open(my $fh, "> $test_file")) {
    close($fh);

  } else {
    die("Can't open $test_file: $!");
  }

  # Make sure the test file is owned by root
  if ($< == 0) {
    unless (chown(0, 0, $test_file)) {
      die("Can't chown $test_file: $!");
    }
  }

  my $config = {
    PidFile => $setup->{pid_file},
    ScoreboardFile => $setup->{scoreboard_file},
    SystemLog => $setup->{log_file},

    AuthUserFile => $setup->{auth_user_file},
    AuthGroupFile => $setup->{auth_group_file},
    AuthOrder => 'mod_auth_file.c',

    AllowOverwrite => 'on',
    RootLogin => 'on',

    IfModules => {
      'mod_cap.c' => {
        CapabilitiesRootRevoke => 'off',
      },

      'mod_delay.c' => {
        DelayEngine => 'off',
      },
    },
  };

  my ($port, $config_user, $config_group) = config_write($setup->{config_file},
    $config);

  # Open pipes, for use between the parent and child processes.  Specifically,
  # the child will indicate when it's done with its test by writing a message
  # to the parent.
  my ($rfh, $wfh);
  unless (pipe($rfh, $wfh)) {
    die("Can't open pipe: $!");
  }

  my $ex;

  # Fork child
  $self->handle_sigchld();
  defined(my $pid = fork()) or die("Can't fork: $!");
  if ($pid) {
    eval {
      my $client = ProFTPD::TestSuite::FTP->new('127.0.0.1', $port);
      $client->login($setup->{user}, $setup->{passwd});

      my $conn = $client->retr_raw('test.txt');
      unless ($conn) {
        die("Failed to RETR test.txt: " . $client->response_code() . " " .
          $client->response_msg());
      }

      my $buf;
      $conn->read($buf, 1024, 25);
      sleep(0.25);
      eval { $conn->close() };

      my $resp_code = $client->response_code();
      my $resp_msg = $client->response_msg();
      $self->assert_transfer_ok($resp_code, $resp_msg);

      $client->quit();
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

sub cap_rootrevoke_default_bug3839 {
  my $self = shift;
  my $tmpdir = $self->{tmpdir};
  my $setup = test_setup($tmpdir, 'cap');

  my $test_file = File::Spec->rel2abs("$tmpdir/test.txt");
  if (open(my $fh, "> $test_file")) {
    close($fh);

  } else {
    die("Can't open $test_file: $!");
  }

  # Make sure the test file is owned by root
  if ($< == 0) {
    unless (chown(0, 0, $test_file)) {
      die("Can't chown $test_file: $!");
    }
  }

  my $config = {
    PidFile => $setup->{pid_file},
    ScoreboardFile => $setup->{scoreboard_file},
    SystemLog => $setup->{log_file},

    AuthUserFile => $setup->{auth_user_file},
    AuthGroupFile => $setup->{auth_group_file},
    AuthOrder => 'mod_auth_file.c',

    AllowOverwrite => 'on',
    RootLogin => 'on',

    IfModules => {
      'mod_cap.c' => {
      },

      'mod_delay.c' => {
        DelayEngine => 'off',
      },
    },
  };

  my ($port, $config_user, $config_group) = config_write($setup->{config_file},
    $config);

  # Open pipes, for use between the parent and child processes.  Specifically,
  # the child will indicate when it's done with its test by writing a message
  # to the parent.
  my ($rfh, $wfh);
  unless (pipe($rfh, $wfh)) {
    die("Can't open pipe: $!");
  }

  my $ex;

  # Fork child
  $self->handle_sigchld();
  defined(my $pid = fork()) or die("Can't fork: $!");
  if ($pid) {
    eval {
      my $client = ProFTPD::TestSuite::FTP->new('127.0.0.1', $port);
      $client->login($setup->{user}, $setup->{passwd});

      my $conn = $client->retr_raw('test.txt');
      unless ($conn) {
        die("Failed to RETR test.txt: " . $client->response_code() . " " .
          $client->response_msg());
      }

      my $buf;
      $conn->read($buf, 1024, 25);
      sleep(0.25);
      eval { $conn->close() };

      my $resp_code = $client->response_code();
      my $resp_msg = $client->response_msg();
      $self->assert_transfer_ok($resp_code, $resp_msg);

      $client->quit();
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

sub cap_rootrevoke_off_nonroot_user_mff_file_user_owner_other_group {
  my $self = shift;
  my $tmpdir = $self->{tmpdir};
  my $setup = test_setup($tmpdir, 'cap');

  my $test_file = File::Spec->rel2abs("$tmpdir/test.dat");
  if (open(my $fh, "> $test_file")) {
    close($fh);

  } else {
    die("Can't open $test_file: $!");
  }

  my $uid = $setup->{uid};
  my $gid = $setup->{gid};

  if ($< == 0) {
    unless (chown($uid, $gid, $test_file)) {
      die("Can't set owner of $test_file to $uid/$gid: $!");
    }
  }

  my $other_gid = 9876;
  my $root_login = 'off';
  my $root_revoke = 'off';
  ftp_mff_unix_group($self, $setup, $test_file, $other_gid, $root_login,
    $root_revoke, 1);
}

sub cap_rootrevoke_off_nonroot_user_mff_file_group_owner_other_group {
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
  my $uid = 100;
  my $gid = $setup->{gid};

  if ($< == 0) {
    unless (chown($uid, $gid, $test_file)) {
      die("Can't set owner of $test_file to $uid/$gid: $!");
    }
  }

  my $other_gid = 9876;
  my $root_login = 'off';
  my $root_revoke = 'off';
  ftp_mff_unix_group($self, $setup, $test_file, $other_gid, $root_login,
    $root_revoke, 1);
}

sub cap_rootrevoke_off_nonroot_user_mff_file_not_owner_other_group {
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
  my $uid = 100;
  my $gid = 100;

  if ($< == 0) {
    unless (chown($uid, $gid, $test_file)) {
      die("Can't set owner of $test_file to $uid/$gid: $!");
    }
  }

  my $other_gid = 9876;
  my $root_login = 'off';
  my $root_revoke = 'off';
  ftp_mff_unix_group($self, $setup, $test_file, $other_gid, $root_login,
    $root_revoke, 1);
}

sub cap_rootrevoke_off_nonroot_user_mff_file_user_owner_own_group {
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

  my $uid = $setup->{uid};
  my $gid = $setup->{gid};

  if ($< == 0) {
    unless (chown($uid, $gid, $test_file)) {
      die("Can't set owner of $test_file to $uid/$gid: $!");
    }
  }

  my $root_login = 'off';
  my $root_revoke = 'off';
  ftp_mff_unix_group($self, $setup, $test_file, $own_gid, $root_login,
    $root_revoke);
}

sub cap_rootrevoke_off_nonroot_user_mff_file_group_owner_own_group {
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
  my $uid = 100;
  my $gid = $setup->{gid};

  if ($< == 0) {
    unless (chown($uid, $gid, $test_file)) {
      die("Can't set owner of $test_file to $uid/$gid: $!");
    }
  }

  my $root_login = 'off';
  my $root_revoke = 'off';
  ftp_mff_unix_group($self, $setup, $test_file, $own_gid, $root_login,
    $root_revoke, 1);
}

sub cap_rootrevoke_off_nonroot_user_mff_file_not_owner_own_group {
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
  my $uid = 100;
  my $gid = 100;

  if ($< == 0) {
    unless (chown($uid, $gid, $test_file)) {
      die("Can't set owner of $test_file to $uid/$gid: $!");
    }
  }

  my $root_login = 'off';
  my $root_revoke = 'off';
  ftp_mff_unix_group($self, $setup, $test_file, $own_gid, $root_login,
    $root_revoke, 1);
}

sub cap_rootrevoke_off_nonroot_user_site_chgrp_file_user_owner {
  my $self = shift;
  my $tmpdir = $self->{tmpdir};
  my $setup = test_setup($tmpdir, 'cap');

  my $test_file = File::Spec->rel2abs("$tmpdir/test.dat");
  if (open(my $fh, "> $test_file")) {
    close($fh);

  } else {
    die("Can't open $test_file: $!");
  }

  my $uid = $setup->{uid};
  my $gid = $setup->{gid};

  if ($< == 0) {
    unless (chown($uid, $gid, $test_file)) {
      die("Can't set owner of $test_file to $uid/$gid: $!");
    }
  }

  my $root_login = 'off';
  my $root_revoke = 'off';
  ftp_site_chgrp($self, $setup, $test_file, $root_login, $root_revoke, 1);
}

sub cap_rootrevoke_off_nonroot_user_site_chgrp_file_group_owner {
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
  my $uid = 100;
  my $gid = $setup->{gid};

  if ($< == 0) {
    unless (chown($uid, $gid, $test_file)) {
      die("Can't set owner of $test_file to $uid/$gid: $!");
    }
  }

  my $root_login = 'off';
  my $root_revoke = 'off';
  ftp_site_chgrp($self, $setup, $test_file, $root_login, $root_revoke, 1);
}

sub cap_rootrevoke_off_nonroot_user_site_chgrp_file_not_owner {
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
  my $uid = 100;
  my $gid = 100;

  if ($< == 0) {
    unless (chown($uid, $gid, $test_file)) {
      die("Can't set owner of $test_file to $uid/$gid: $!");
    }
  }

  my $root_login = 'off';
  my $root_revoke = 'off';
  ftp_site_chgrp($self, $setup, $test_file, $root_login, $root_revoke, 1);
}

sub cap_rootrevoke_off_nonroot_user_userowner_config_file_user_owner {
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

  if ($< == 0) {
    unless (chown($setup->{uid}, $setup->{gid}, $test_file)) {
      die("Can't set owner of $test_file to $setup->{uid}/$setup->{gid}: $!");
    }
  }

  my $ex;

  eval {
    my $root_login = 'off';
    my $root_revoke = 'off';

    # We have an existing file, thus need AllowOverwrite on.
    my $allow_overwrite = 'on';

    ftp_userowner_upload($self, $setup, $test_file, $other_user,
      $root_login, $root_revoke, $allow_overwrite);

    my $owning_uid = (stat($test_file))[4];
    $self->assert($other_id == $owning_uid,
      test_msg("Expected UID $other_id, got $owning_uid"));
  };
  if ($@) {
    $ex = $@ unless $ex;
  }

  test_cleanup($setup, $ex);
}

sub cap_rootrevoke_off_nonroot_user_userowner_config_file_group_owner {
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

  my $orig_uid = 100;

  if ($< == 0) {
    unless (chown($orig_uid, $setup->{gid}, $test_file)) {
      die("Can't set owner of $test_file to $orig_uid/$setup->{gid}: $!");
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

    ftp_userowner_upload($self, $setup, $test_file, $other_user,
      $root_login, $root_revoke, $allow_overwrite, 1);

    my $owning_uid = (stat($test_file))[4];

    $self->assert($orig_uid == $owning_uid,
      test_msg("Expected UID $orig_uid, got $owning_uid"));
  };
  if ($@) {
    $ex = $@ unless $ex;
  }

  test_cleanup($setup, $ex);
}

sub cap_rootrevoke_off_nonroot_user_userowner_config_file_not_owner {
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

  my $orig_uid = 100;
  my $orig_gid = 100;

  if ($< == 0) {
    unless (chown($orig_uid, $orig_gid, $test_file)) {
      die("Can't set owner of $test_file to $orig_uid/$orig_gid: $!");
    }
  }

  my $ex;

  eval {
    my $root_login = 'off';
    my $root_revoke = 'off';

    # We have an existing file, thus need AllowOverwrite on.
    my $allow_overwrite = 'on';

    ftp_userowner_upload($self, $setup, $test_file, $other_user,
      $root_login, $root_revoke, $allow_overwrite, 1);

    my $owning_uid = (stat($test_file))[4];

    $self->assert($orig_uid == $owning_uid,
      test_msg("Expected UID $orig_uid, got $owning_uid"));
  };
  if ($@) {
    $ex = $@ unless $ex;
  }

  test_cleanup($setup, $ex);
}

sub cap_rootrevoke_off_nonroot_user_userowner_config_file_not_exists {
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

    # We have do not have an existing file, thus no need for AllowOverwrite.
    my $allow_overwrite = 'off';

    ftp_userowner_upload($self, $setup, $test_file, $other_user,
      $root_login, $root_revoke, $allow_overwrite);

    my $owning_uid = (stat($test_file))[4];

    $self->assert($other_id == $owning_uid,
      test_msg("Expected UID $other_id, got $owning_uid"));
  };
  if ($@) {
    $ex = $@ unless $ex;
  }

  test_cleanup($setup, $ex);
}

sub cap_rootrevoke_off_nonroot_user_userowner_config_mff_file_user_owner_other_group {
  my $self = shift;
  my $tmpdir = $self->{tmpdir};
  my $setup = test_setup($tmpdir, 'cap');

  my $other_user = 'wu-ftpd';
  my $other_id = 6789;
  my $mff_gid = 5432;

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

    ftp_userowner_mff_unix_group($self, $setup, $test_file, $other_user,
      $mff_gid, $root_login, $root_revoke, 1);

    my $owning_gid = (stat($test_file))[5];

    $self->assert($file_gid == $owning_gid,
      test_msg("Expected GID $file_gid, got $owning_gid"));
  };
  if ($@) {
    $ex = $@ unless $ex;
  }

  test_cleanup($setup, $ex);
}

sub cap_rootrevoke_off_nonroot_user_userowner_config_mff_file_group_owner_other_group {
  my $self = shift;
  my $tmpdir = $self->{tmpdir};
  my $setup = test_setup($tmpdir, 'cap');

  my $other_user = 'wu-ftpd';
  my $other_id = 6789;
  my $mff_gid = 5432;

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
    my $root_login = 'off';
    my $root_revoke = 'off';

    ftp_userowner_mff_unix_group($self, $setup, $test_file, $other_user,
      $mff_gid, $root_login, $root_revoke, 1);

    my $owning_gid = (stat($test_file))[5];

    $self->assert($file_gid == $owning_gid,
      test_msg("Expected GID $file_gid, got $owning_gid"));
  };
  if ($@) {
    $ex = $@ unless $ex;
  }

  test_cleanup($setup, $ex);
}

sub cap_rootrevoke_off_nonroot_user_userowner_config_mff_file_not_owner_other_group {
  my $self = shift;
  my $tmpdir = $self->{tmpdir};
  my $setup = test_setup($tmpdir, 'cap');

  my $other_user = 'wu-ftpd';
  my $other_id = 6789;
  my $mff_gid = 5432;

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

    ftp_userowner_mff_unix_group($self, $setup, $test_file, $other_user,
      $mff_gid, $root_login, $root_revoke, 1);

    my $owning_gid = (stat($test_file))[5];

    $self->assert($file_gid == $owning_gid,
      test_msg("Expected GID $file_gid, got $owning_gid"));
  };
  if ($@) {
    $ex = $@ unless $ex;
  }

  test_cleanup($setup, $ex);
}

sub cap_rootrevoke_off_nonroot_user_groupowner_config_file_user_owner {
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

  if ($< == 0) {
    unless (chown($setup->{uid}, $setup->{gid}, $test_file)) {
      die("Can't set owner of $test_file to $setup->{uid}/$setup->{gid}: $!");
    }
  }

  my $ex;

  eval {
    my $root_login = 'off';
    my $root_revoke = 'off';

    # We have an existing file, thus need AllowOverwrite on.
    my $allow_overwrite = 'on';

    ftp_groupowner_upload($self, $setup, $test_file, $other_group,
      $root_login, $root_revoke, $allow_overwrite);

    my $owning_gid = (stat($test_file))[5];
    $self->assert($other_gid == $owning_gid,
      test_msg("Expected GID $other_gid, got $owning_gid"));
  };
  if ($@) {
    $ex = $@ unless $ex;
  }

  test_cleanup($setup, $ex);
}

sub cap_rootrevoke_off_nonroot_user_groupowner_config_file_group_owner {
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

  my $orig_uid = 100;

  if ($< == 0) {
    unless (chown($orig_uid, $setup->{gid}, $test_file)) {
      die("Can't set owner of $test_file to $orig_uid/$setup->{gid}: $!");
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

    ftp_groupowner_upload($self, $setup, $test_file, $other_group,
      $root_login, $root_revoke, $allow_overwrite, 1);

    my $owning_gid = (stat($test_file))[5];

    $self->assert($setup->{gid} == $owning_gid,
      test_msg("Expected GID $setup->{gid}, got $owning_gid"));
  };
  if ($@) {
    $ex = $@ unless $ex;
  }

  test_cleanup($setup, $ex);
}

sub cap_rootrevoke_off_nonroot_user_groupowner_config_file_not_owner {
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

  my $orig_uid = 100;
  my $orig_gid = 100;

  if ($< == 0) {
    unless (chown($orig_uid, $orig_gid, $test_file)) {
      die("Can't set owner of $test_file to $orig_uid/$orig_gid: $!");
    }
  }

  my $ex;

  eval {
    my $root_login = 'off';
    my $root_revoke = 'off';

    # We have an existing file, thus need AllowOverwrite on.
    my $allow_overwrite = 'on';

    ftp_groupowner_upload($self, $setup, $test_file, $other_group,
      $root_login, $root_revoke, $allow_overwrite, 1);

    my $owning_gid = (stat($test_file))[5];

    $self->assert($orig_gid == $owning_gid,
      test_msg("Expected GID $orig_gid, got $owning_gid"));
  };
  if ($@) {
    $ex = $@ unless $ex;
  }

  test_cleanup($setup, $ex);
}

sub cap_rootrevoke_off_nonroot_user_groupowner_config_file_not_exists {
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

    ftp_groupowner_upload($self, $setup, $test_file, $other_group,
      $root_login, $root_revoke, $allow_overwrite);

    my $owning_gid = (stat($test_file))[5];

    $self->assert($other_gid == $owning_gid,
      test_msg("Expected GID $other_gid, got $owning_gid"));
  };
  if ($@) {
    $ex = $@ unless $ex;
  }

  test_cleanup($setup, $ex);
}

sub cap_rootrevoke_off_root_user_mff_file_user_owner_other_group {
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

  # We don't have setup here yet, but these IDs match what setup uses,
  # resulting in a file owned by the UID/GID of the logged-in user.
  my $uid = $setup->{uid};
  my $gid = $setup->{gid};

  if ($< == 0) {
    unless (chown($uid, $gid, $test_file)) {
      die("Can't set owner of $test_file to $uid/$gid: $!");
    }
  }

  my $other_gid = 9876;
  my $root_login = 'on';
  my $root_revoke = 'off';
  ftp_mff_unix_group($self, $setup, $test_file, $other_gid, $root_login,
    $root_revoke, 1);
}

sub cap_rootrevoke_off_root_user_mff_file_group_owner_other_group {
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

  # We don't have setup here yet, but this GID matches what setup uses,
  # resulting in a file owned by the GID of the logged-in user.
  my $uid = 100;
  my $gid = $setup->{gid};

  if ($< == 0) {
    unless (chown($uid, $gid, $test_file)) {
      die("Can't set owner of $test_file to $uid/$gid: $!");
    }
  }

  my $other_gid = 9876;
  my $root_login = 'on';
  my $root_revoke = 'off';
  ftp_mff_unix_group($self, $setup, $test_file, $other_gid, $root_login,
    $root_revoke, 1);
}

sub cap_rootrevoke_off_root_user_mff_file_not_owner_other_group {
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
  my $uid = 100;
  my $gid = 100;

  if ($< == 0) {
    unless (chown($uid, $gid, $test_file)) {
      die("Can't set owner of $test_file to $uid/$gid: $!");
    }
  }

  my $other_gid = 9876;
  my $root_login = 'on';
  my $root_revoke = 'off';
  ftp_mff_unix_group($self, $setup, $test_file, $other_gid, $root_login,
    $root_revoke, 1);
}

sub cap_rootrevoke_off_root_user_mff_file_user_owner_own_group {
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

  # We don't have setup here yet, but these IDs match what setup uses,
  # resulting in a file owned by the UID/GID of the logged-in user.
  my $uid = $setup->{uid};
  my $gid = $setup->{gid};

  if ($< == 0) {
    unless (chown($uid, $gid, $test_file)) {
      die("Can't set owner of $test_file to $uid/$gid: $!");
    }
  }

  my $root_login = 'on';
  my $root_revoke = 'off';
  ftp_mff_unix_group($self, $setup, $test_file, $own_gid, $root_login,
    $root_revoke);
}

sub cap_rootrevoke_off_root_user_mff_file_group_owner_own_group {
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

  # We don't have setup here yet, but this GID matches what setup uses,
  # resulting in a file owned by the GID of the logged-in user.
  my $uid = 100;
  my $gid = $setup->{gid};

  if ($< == 0) {
    unless (chown($uid, $gid, $test_file)) {
      die("Can't set owner of $test_file to $uid/$gid: $!");
    }
  }

  my $root_login = 'on';
  my $root_revoke = 'off';
  ftp_mff_unix_group($self, $setup, $test_file, $own_gid, $root_login,
    $root_revoke, 1);
}

sub cap_rootrevoke_off_root_user_mff_file_not_owner_own_group {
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
  my $uid = 100;
  my $gid = 100;

  if ($< == 0) {
    unless (chown($uid, $gid, $test_file)) {
      die("Can't set owner of $test_file to $uid/$gid: $!");
    }
  }

  my $root_login = 'on';
  my $root_revoke = 'off';
  ftp_mff_unix_group($self, $setup, $test_file, $own_gid, $root_login,
    $root_revoke, 1);
}

sub cap_rootrevoke_off_root_user_site_chgrp_file_user_owner {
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

  my $uid = $setup->{uid};
  my $gid = $setup->{gid};

  if ($< == 0) {
    unless (chown($uid, $gid, $test_file)) {
      die("Can't set owner of $test_file to $uid/$gid: $!");
    }
  }

  my $root_login = 'on';
  my $root_revoke = 'off';
  ftp_site_chgrp($self, $setup, $test_file, $root_login, $root_revoke, 1);
}

sub cap_rootrevoke_off_root_user_site_chgrp_file_group_owner {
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
  my $uid = 100;
  my $gid = $setup->{gid};

  if ($< == 0) {
    unless (chown($uid, $gid, $test_file)) {
      die("Can't set owner of $test_file to $uid/$gid: $!");
    }
  }

  my $root_login = 'on';
  my $root_revoke = 'off';
  ftp_site_chgrp($self, $setup, $test_file, $root_login, $root_revoke, 1);
}

sub cap_rootrevoke_off_root_user_site_chgrp_file_not_owner {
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
  my $uid = 100;
  my $gid = 100;

  if ($< == 0) {
    unless (chown($uid, $gid, $test_file)) {
      die("Can't set owner of $test_file to $uid/$gid: $!");
    }
  }

  my $root_login = 'on';
  my $root_revoke = 'off';
  ftp_site_chgrp($self, $setup, $test_file, $root_login, $root_revoke, 1);
}

sub cap_rootrevoke_off_root_user_userowner_config_file_user_owner {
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

  if ($< == 0) {
    unless (chown($setup->{uid}, $setup->{gid}, $test_file)) {
      die("Can't set owner of $test_file to $setup->{uid}/$setup->{gid}: $!");
    }
  }

  my $ex;

  eval {
    my $root_login = 'on';
    my $root_revoke = 'off';

    # We have an existing file, thus need AllowOverwrite on.
    my $allow_overwrite = 'on';

    ftp_userowner_upload($self, $setup, $test_file, $other_user,
      $root_login, $root_revoke, $allow_overwrite);

    my $owning_uid = (stat($test_file))[4];
    $self->assert($other_id == $owning_uid,
      test_msg("Expected UID $other_id, got $owning_uid"));
  };
  if ($@) {
    $ex = $@ unless $ex;
  }

  test_cleanup($setup, $ex);
}

sub cap_rootrevoke_off_root_user_userowner_config_file_group_owner {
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

  my $orig_uid = 100;

  if ($< == 0) {
    unless (chown($orig_uid, $setup->{gid}, $test_file)) {
      die("Can't set owner of $test_file to $orig_uid/$setup->{gid}: $!");
    }
  }

  my $ex;

  # Interestingly, in this situation we do NOT see the UserOwner's UID here,
  # and the upload fails with "Permission denied", because the logged-in user
  # cannot open the file -- even though the logged-in user has root privs.
  # Why not?  Because of mod_cap.  Nice.

  eval {
    my $root_login = 'on';
    my $root_revoke = 'off';

    # We have an existing file, thus need AllowOverwrite on.
    my $allow_overwrite = 'on';

    ftp_userowner_upload($self, $setup, $test_file, $other_user,
      $root_login, $root_revoke, $allow_overwrite, 1);

    my $owning_uid = (stat($test_file))[4];

    $self->assert($orig_uid == $owning_uid,
      test_msg("Expected UID $orig_uid, got $owning_uid"));
  };
  if ($@) {
    $ex = $@ unless $ex;
  }

  test_cleanup($setup, $ex);
}

sub cap_rootrevoke_off_root_user_userowner_config_file_not_owner {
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

  my $orig_uid = 100;
  my $orig_gid = 100;

  if ($< == 0) {
    unless (chown($orig_uid, $orig_gid, $test_file)) {
      die("Can't set owner of $test_file to $orig_uid/$orig_gid: $!");
    }
  }

  my $ex;

  eval {
    my $root_login = 'on';
    my $root_revoke = 'off';

    # We have an existing file, thus need AllowOverwrite on.
    my $allow_overwrite = 'on';

    ftp_userowner_upload($self, $setup, $test_file, $other_user,
      $root_login, $root_revoke, $allow_overwrite, 1);

    my $owning_uid = (stat($test_file))[4];

    $self->assert($orig_uid == $owning_uid,
      test_msg("Expected UID $orig_uid, got $owning_uid"));
  };
  if ($@) {
    $ex = $@ unless $ex;
  }

  test_cleanup($setup, $ex);
}

sub cap_rootrevoke_off_root_user_userowner_config_file_not_exists {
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

    # We have do not have an existing file, thus no need for AllowOverwrite.
    my $allow_overwrite = 'off';

    ftp_userowner_upload($self, $setup, $test_file, $other_user,
      $root_login, $root_revoke, $allow_overwrite);

    my $owning_uid = (stat($test_file))[4];

    $self->assert($other_id == $owning_uid,
      test_msg("Expected UID $other_id, got $owning_uid"));
  };
  if ($@) {
    $ex = $@ unless $ex;
  }

  test_cleanup($setup, $ex);
}

sub cap_rootrevoke_off_root_user_userowner_config_mff_file_user_owner_other_group {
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
  my $mff_gid = 5432;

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

    ftp_userowner_mff_unix_group($self, $setup, $test_file, $other_user,
      $mff_gid, $root_login, $root_revoke);

    my $owning_gid = (stat($test_file))[5];

    $self->assert($mff_gid == $owning_gid,
      test_msg("Expected GID $mff_gid, got $owning_gid"));
  };
  if ($@) {
    $ex = $@ unless $ex;
  }

  test_cleanup($setup, $ex);
}

sub cap_rootrevoke_off_root_user_userowner_config_mff_file_group_owner_other_group {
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
  my $mff_gid = 5432;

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
    my $root_login = 'on';
    my $root_revoke = 'off';

    ftp_userowner_mff_unix_group($self, $setup, $test_file, $other_user,
      $mff_gid, $root_login, $root_revoke);

    my $owning_gid = (stat($test_file))[5];

    $self->assert($mff_gid == $owning_gid,
      test_msg("Expected GID $mff_gid, got $owning_gid"));
  };
  if ($@) {
    $ex = $@ unless $ex;
  }

  test_cleanup($setup, $ex);
}

sub cap_rootrevoke_off_root_user_userowner_config_mff_file_not_owner_other_group {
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
  my $mff_gid = 5432;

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
    my $root_login = 'on';
    my $root_revoke = 'off';

    ftp_userowner_mff_unix_group($self, $setup, $test_file, $other_user,
      $mff_gid, $root_login, $root_revoke);

    my $owning_gid = (stat($test_file))[5];

    $self->assert($mff_gid == $owning_gid,
      test_msg("Expected GID $mff_gid, got $owning_gid"));
  };
  if ($@) {
    $ex = $@ unless $ex;
  }

  test_cleanup($setup, $ex);
}

sub cap_rootrevoke_off_root_user_groupowner_config_file_user_owner {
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

  if ($< == 0) {
    unless (chown($setup->{uid}, $setup->{gid}, $test_file)) {
      die("Can't set owner of $test_file to $setup->{uid}/$setup->{gid}: $!");
    }
  }

  my $ex;

  eval {
    my $root_login = 'on';
    my $root_revoke = 'off';

    # We have an existing file, thus need AllowOverwrite on.
    my $allow_overwrite = 'on';

    ftp_groupowner_upload($self, $setup, $test_file, $other_group,
      $root_login, $root_revoke, $allow_overwrite);

    my $owning_gid = (stat($test_file))[5];
    $self->assert($other_gid == $owning_gid,
      test_msg("Expected GID $other_gid, got $owning_gid"));
  };
  if ($@) {
    $ex = $@ unless $ex;
  }

  test_cleanup($setup, $ex);
}

sub cap_rootrevoke_off_root_user_groupowner_config_file_group_owner {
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

  my $orig_uid = 100;

  if ($< == 0) {
    unless (chown($orig_uid, $setup->{gid}, $test_file)) {
      die("Can't set owner of $test_file to $orig_uid/$setup->{gid}: $!");
    }
  }

  my $ex;

  # Interestingly, in this situation we do NOT see the GroupOwner's GID here,
  # and the upload fails with "Permission denied", because the logged-in user
  # cannot open the file -- even though the logged-in user has root privs.
  # Why not?  Because of mod_cap.  Nice.

  eval {
    my $root_login = 'on';
    my $root_revoke = 'off';

    # We have an existing file, thus need AllowOverwrite on.
    my $allow_overwrite = 'on';

    ftp_groupowner_upload($self, $setup, $test_file, $other_group,
      $root_login, $root_revoke, $allow_overwrite, 1);

    my $owning_gid = (stat($test_file))[5];

    $self->assert($setup->{gid} == $owning_gid,
      test_msg("Expected GID $setup->{gid}, got $owning_gid"));
  };
  if ($@) {
    $ex = $@ unless $ex;
  }

  test_cleanup($setup, $ex);
}

sub cap_rootrevoke_off_root_user_groupowner_config_file_not_owner {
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

  my $orig_uid = 100;
  my $orig_gid = 100;

  if ($< == 0) {
    unless (chown($orig_uid, $orig_gid, $test_file)) {
      die("Can't set owner of $test_file to $orig_uid/$orig_gid: $!");
    }
  }

  my $ex;

  eval {
    my $root_login = 'on';
    my $root_revoke = 'off';

    # We have an existing file, thus need AllowOverwrite on.
    my $allow_overwrite = 'on';

    ftp_groupowner_upload($self, $setup, $test_file, $other_group,
      $root_login, $root_revoke, $allow_overwrite, 1);

    my $owning_gid = (stat($test_file))[5];

    $self->assert($orig_gid == $owning_gid,
      test_msg("Expected GID $orig_gid, got $owning_gid"));
  };
  if ($@) {
    $ex = $@ unless $ex;
  }

  test_cleanup($setup, $ex);
}

sub cap_rootrevoke_off_root_user_groupowner_config_file_not_exists {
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

    ftp_groupowner_upload($self, $setup, $test_file, $other_group,
      $root_login, $root_revoke, $allow_overwrite);

    my $owning_gid = (stat($test_file))[5];

    $self->assert($other_gid == $owning_gid,
      test_msg("Expected GID $other_gid, got $owning_gid"));
  };
  if ($@) {
    $ex = $@ unless $ex;
  }

  test_cleanup($setup, $ex);
}

1;
