package ProFTPD::Tests::Modules::mod_radius;

use lib qw(t/lib);
use base qw(ProFTPD::TestSuite::Child);
use strict;

use Digest::MD5 qw(md5);
use File::Spec;
use IO::Handle;
use IO::Select;
use IO::Socket::INET;

use ProFTPD::TestSuite::FTP;
use ProFTPD::TestSuite::Utils qw(:auth :config :running :test :testsuite);

$| = 1;

my $order = 0;

my $TESTS = {
  radius_auth => {
    order => ++$order,
    test_class => [qw(forking)],
  },

  radius_auth_username_too_long_issue2330 => {
    order => ++$order,
    test_class => [qw(bug forking)],
  },

  radius_auth_passwd_too_long_issue2330 => {
    order => ++$order,
    test_class => [qw(bug forking)],
  },

  radius_auth_passwd_too_long_redux_issue2330 => {
    order => ++$order,
    test_class => [qw(bug forking)],
  },

  radius_acct => {
    order => ++$order,
    test_class => [qw(forking)],
  },

  radius_acct_aborted_xfer_bug3278 => {
    order => ++$order,
    test_class => [qw(bug forking)],
  },

  radius_userinfo_var_u => {
    order => ++$order,
    test_class => [qw(forking)],
  },

  radius_userinfo_short_vsa => {
    order => ++$order,
    test_class => [qw(forking)],
  },

  radius_userinfo_vsa => {
    order => ++$order,
    test_class => [qw(forking)],
  },

};

sub new {
  return shift()->SUPER::new(@_);
}

sub list_tests {
  my @tests = testsuite_get_runnable_tests($TESTS);

  my $skipped_tests = {};

  # Many of the existing test cases require an external RADIUS server such
  # as FreeRADIUS, specified via environment variables:
  #
  #  RADIUS_PASSWD
  #  RADIUS_SERVER
  #  RADIUS_USER
  #
  # If these environment variables are not specified, skip those tests.
  if (!defined($ENV{RADIUS_PASSWD}) &&
      !defined($ENV{RADIUS_SERVER}) &&
      !defined($ENV{RADIUS_USER})) {
    $skipped_tests->{radius_auth} = 1;
    $skipped_tests->{radius_auth_username_too_long_issue2330} = 1;
    $skipped_tests->{radius_auth_passwd_too_long_issue2330} = 1;
    $skipped_tests->{radius_auth_passwd_too_long_redux_issue2330} = 1;
    $skipped_tests->{radius_acct} = 1;
    $skipped_tests->{radius_acct_aborted_xfer_bug3278} = 1;
    $skipped_tests->{radius_userinfo_var_u} = 1;
  }

  foreach my $key (keys(%$skipped_tests)) {
    my $ntests = scalar(@tests);
    for (my $i = 0; $i < $ntests; $i++) {
      if ($tests[$i] eq $key) {
        splice(@tests, $i, 1);
        last;
      }
    }
  }

  return @tests;
}

sub radius_auth {
  my $self = shift;
  my $tmpdir = $self->{tmpdir};

  my $radius_user = 'proftpd';
  if ($ENV{RADIUS_USER}) {
    $radius_user = $ENV{RADIUS_USER};
  }

  my $radius_passwd = 'test';
  if ($ENV{RADIUS_PASSWD}) {
    $radius_passwd = $ENV{RADIUS_PASSWD};
  }

  my $radius_server = '127.0.0.1';
  if ($ENV{RADIUS_SERVER}) {
    $radius_server = $ENV{RADIUS_SERVER};
  }

  my $setup = test_setup($tmpdir, 'radius', $radius_user, $radius_passwd);

  my $config = {
    PidFile => $setup->{pid_file},
    ScoreboardFile => $setup->{scoreboard_file},
    SystemLog => $setup->{log_file},
    TraceLog => $setup->{log_file},
    Trace => 'auth:10 radius:20',

    IfModules => {
      'mod_delay.c' => {
        DelayEngine => 'off',
      },

      'mod_radius.c' => {
        RadiusEngine => 'on',
        RadiusLog => $setup->{log_file},
        RadiusAuthServer => "$radius_server:1812 testing123 5",
        RadiusUserInfo => "$setup->{uid} $setup->{gid} $setup->{home_dir} /bin/bash",
        RadiusGroupInfo => "$setup->{group} $radius_user $setup->{gid}",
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

  # Make sure that radiusd is running before running these tests, e.g.:
  #
  #  sudo /path/to/freeradius-dir/sbin/radiusd -X -f -xx

  # Fork child
  $self->handle_sigchld();
  defined(my $pid = fork()) or die("Can't fork: $!");
  if ($pid) {
    eval {
      # Allow for server startup
      sleep(1);

      my $client = ProFTPD::TestSuite::FTP->new('127.0.0.1', $port);
      $client->login($setup->{user}, $setup->{passwd});

      my $resp_code = $client->response_code();
      my $resp_msg = $client->response_msg();
      $client->quit();

      my $expected = 230;
      $self->assert($expected == $resp_code,
        test_msg("Expected response code $expected, got $resp_code"));

      $expected = "User $setup->{user} logged in";
      $self->assert($expected eq $resp_msg,
        test_msg("Expected response message '$expected', got '$resp_msg'"));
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

  server_stop($setup->{pid_file});
  $self->assert_child_ok($pid);

  test_cleanup($setup, $ex);
}

sub radius_auth_username_too_long_issue2330 {
  my $self = shift;
  my $tmpdir = $self->{tmpdir};

  my $radius_user = 'proftpd';
  if ($ENV{RADIUS_USER}) {
    $radius_user = $ENV{RADIUS_USER};
  }

  my $radius_passwd = 'test';
  if ($ENV{RADIUS_PASSWD}) {
    $radius_passwd = $ENV{RADIUS_PASSWD};
  }

  my $radius_server = '127.0.0.1';
  if ($ENV{RADIUS_SERVER}) {
    $radius_server = $ENV{RADIUS_SERVER};
  }

  my $setup = test_setup($tmpdir, 'radius', $radius_user, $radius_passwd);

  # PR_TUNABLE_LOGIN_MAX, enforced by mod_auth, is 256 by default.  But
  # RADIUS packet attributes are usually only 255 bytes (253 bytes of data
  # preceded by 2 bytes for the data length).  Let's see what happens if
  # we use a username whose length threads that needle, eh?
  my $bad_username = ('A' x 255);

  my $config = {
    PidFile => $setup->{pid_file},
    ScoreboardFile => $setup->{scoreboard_file},
    SystemLog => $setup->{log_file},
    TraceLog => $setup->{log_file},
    Trace => 'auth:10 radius:20',

    IfModules => {
      'mod_delay.c' => {
        DelayEngine => 'off',
      },

      'mod_radius.c' => {
        RadiusEngine => 'on',
        RadiusLog => $setup->{log_file},
        RadiusAuthServer => "$radius_server:1812 testing123 5",
        RadiusUserInfo => "$setup->{uid} $setup->{gid} $setup->{home_dir} /bin/bash",
        RadiusGroupInfo => "$setup->{group} $radius_user $setup->{gid}",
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

  # Make sure that radiusd is running before running these tests, e.g.:
  #
  #  sudo /path/to/freeradius-dir/sbin/radiusd -X -f -xx

  # Fork child
  $self->handle_sigchld();
  defined(my $pid = fork()) or die("Can't fork: $!");
  if ($pid) {
    eval {
      # Allow for server startup
      sleep(1);

      my $client = ProFTPD::TestSuite::FTP->new('127.0.0.1', $port, 0, 10);
      eval { $client->login($bad_username, $setup->{passwd}) };
      unless ($@) {
        die("Login succeeded unexpectedly");
      }

      my $resp_code = $client->response_code();
      my $resp_msg = $client->response_msg();
      $client->quit();

      my $expected = 530;
      $self->assert($expected == $resp_code,
        test_msg("Expected response code $expected, got $resp_code"));

      $expected = "Login incorrect.";
      $self->assert($expected eq $resp_msg,
        test_msg("Expected response message '$expected', got '$resp_msg'"));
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

  server_stop($setup->{pid_file});
  $self->assert_child_ok($pid);

  eval {
    if (open(my $fh, "< $setup->{log_file}")) {
      my $ok = 0;

      while (my $line = <$fh>) {
        chomp($line);

        if ($ENV{TEST_VERBOSE}) {
          print STDERR "# $line\n";
        }

        if ($line =~ /client-supplied username length/) {
          $ok = 1;
          last;
        }
      }

      close($fh);
      $self->assert($ok, test_msg("Did not see expected Trace message"));

    } else {
      die("Can't read $setup->{log_file}: $!");
    }

  };
  if ($@) {
    $ex = $@ unless $ex;
  }

  test_cleanup($setup, $ex);
}

sub radius_auth_passwd_too_long_issue2330 {
  my $self = shift;
  my $tmpdir = $self->{tmpdir};

  my $radius_user = 'proftpd';
  if ($ENV{RADIUS_USER}) {
    $radius_user = $ENV{RADIUS_USER};
  }

  my $radius_server = '127.0.0.1';
  if ($ENV{RADIUS_SERVER}) {
    $radius_server = $ENV{RADIUS_SERVER};
  }

  my $setup = test_setup($tmpdir, 'radius', $radius_user, 'test');

  my $bad_passwd = ('A' x 1024) . 'B';

  my $config = {
    PidFile => $setup->{pid_file},
    ScoreboardFile => $setup->{scoreboard_file},
    SystemLog => $setup->{log_file},
    TraceLog => $setup->{log_file},
    Trace => 'auth:10 radius:20',

    IfModules => {
      'mod_delay.c' => {
        DelayEngine => 'off',
      },

      'mod_radius.c' => {
        RadiusEngine => 'on',
        RadiusLog => $setup->{log_file},
        RadiusAuthServer => "$radius_server:1812 testing123 5",
        RadiusUserInfo => "$setup->{uid} $setup->{gid} $setup->{home_dir} /bin/bash",
        RadiusGroupInfo => "$setup->{group} $radius_user $setup->{gid}",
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

  # Make sure that radiusd is running before running these tests, e.g.:
  #
  #  sudo /path/to/freeradius-dir/sbin/radiusd -X -f -xx

  # Fork child
  $self->handle_sigchld();
  defined(my $pid = fork()) or die("Can't fork: $!");
  if ($pid) {
    eval {
      # Allow for server startup
      sleep(1);

      my $client = ProFTPD::TestSuite::FTP->new('127.0.0.1', $port);
      eval { $client->login($setup->{user}, $bad_passwd) };
      unless ($@) {
        die("Login succeeded unexpectedly");
      }

      my $resp_code = $client->response_code();
      my $resp_msg = $client->response_msg();
      $client->quit();

      my $expected = 501;
      $self->assert($expected == $resp_code,
        test_msg("Expected response code $expected, got $resp_code"));

      $expected = "Login incorrect.";
      $self->assert($expected eq $resp_msg,
        test_msg("Expected response message '$expected', got '$resp_msg'"));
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

  server_stop($setup->{pid_file});
  $self->assert_child_ok($pid);

  test_cleanup($setup, $ex);
}

sub radius_auth_passwd_too_long_redux_issue2330 {
  my $self = shift;
  my $tmpdir = $self->{tmpdir};

  my $radius_user = 'proftpd';
  if ($ENV{RADIUS_USER}) {
    $radius_user = $ENV{RADIUS_USER};
  }

  my $radius_server = '127.0.0.1';
  if ($ENV{RADIUS_SERVER}) {
    $radius_server = $ENV{RADIUS_SERVER};
  }

  my $setup = test_setup($tmpdir, 'radius', $radius_user, 'test');

  # Based on the maximum length allowed by the RADIUS attribute format,
  # passwords longer than 253 are still troublesome.
  my $bad_passwd = ('A' x 253) . 'B';

  my $config = {
    PidFile => $setup->{pid_file},
    ScoreboardFile => $setup->{scoreboard_file},
    SystemLog => $setup->{log_file},
    TraceLog => $setup->{log_file},
    Trace => 'auth:10 radius:20',

    IfModules => {
      'mod_delay.c' => {
        DelayEngine => 'off',
      },

      'mod_radius.c' => {
        RadiusEngine => 'on',
        RadiusLog => $setup->{log_file},
        RadiusAuthServer => "$radius_server:1812 testing123 5",
        RadiusUserInfo => "$setup->{uid} $setup->{gid} $setup->{home_dir} /bin/bash",
        RadiusGroupInfo => "$setup->{group} $radius_user $setup->{gid}",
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

  # Make sure that radiusd is running before running these tests, e.g.:
  #
  #  sudo /path/to/freeradius-dir/sbin/radiusd -X -f -xx

  # Fork child
  $self->handle_sigchld();
  defined(my $pid = fork()) or die("Can't fork: $!");
  if ($pid) {
    eval {
      # Allow for server startup
      sleep(1);

      my $client = ProFTPD::TestSuite::FTP->new('127.0.0.1', $port);
      eval { $client->login($setup->{user}, $bad_passwd) };
      unless ($@) {
        die("Login succeeded unexpectedly");
      }

      my $resp_code = $client->response_code();
      my $resp_msg = $client->response_msg();
      $client->quit();

      my $expected = 501;
      $self->assert($expected == $resp_code,
        test_msg("Expected response code $expected, got $resp_code"));

      $expected = "Login incorrect.";
      $self->assert($expected eq $resp_msg,
        test_msg("Expected response message '$expected', got '$resp_msg'"));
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

  server_stop($setup->{pid_file});
  $self->assert_child_ok($pid);

  test_cleanup($setup, $ex);
}

sub radius_acct {
  my $self = shift;
  my $tmpdir = $self->{tmpdir};

  my $radius_user = 'proftpd';
  if ($ENV{RADIUS_USER}) {
    $radius_user = $ENV{RADIUS_USER};
  }

  my $radius_passwd = 'test';
  if ($ENV{RADIUS_PASSWD}) {
    $radius_passwd = $ENV{RADIUS_PASSWD};
  }

  my $radius_server = '127.0.0.1';
  if ($ENV{RADIUS_SERVER}) {
    $radius_server = $ENV{RADIUS_SERVER};
  }

  my $setup = test_setup($tmpdir, 'radius', $radius_user, $radius_passwd);

  my $config = {
    PidFile => $setup->{pid_file},
    ScoreboardFile => $setup->{scoreboard_file},
    SystemLog => $setup->{log_file},
    TraceLog => $setup->{log_file},
    Trace => 'auth:10 radius:20',

    IfModules => {
      'mod_delay.c' => {
        DelayEngine => 'off',
      },

      'mod_radius.c' => {
        RadiusEngine => 'on',
        RadiusLog => $setup->{log_file},
        RadiusAuthServer => "$radius_server:1812 testing123 5",
        RadiusAcctServer => "$radius_server:1813 testing123 5",
        RadiusUserInfo => "$setup->{uid} $setup->{gid} $setup->{home_dir} /bin/bash",
        RadiusGroupInfo => "$setup->{group} $setup->{user} $setup->{gid}",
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

  # Make sure that radiusd is running before running these tests, e.g.:
  #
  #  sudo /path/to/freeradius-dir/sbin/radiusd -X -f -xx

  # Fork child
  $self->handle_sigchld();
  defined(my $pid = fork()) or die("Can't fork: $!");
  if ($pid) {
    eval {
      # Allow for server startup
      sleep(1);

      my $client = ProFTPD::TestSuite::FTP->new('127.0.0.1', $port);
      $client->login($setup->{user}, $setup->{passwd});

      my $resp_code = $client->response_code();
      my $resp_msg = $client->response_msg();
      $client->quit();

      my $expected = 230;
      $self->assert($expected == $resp_code,
        test_msg("Expected response code $expected, got $resp_code"));

      $expected = "User $setup->{user} logged in";
      $self->assert($expected eq $resp_msg,
        test_msg("Expected response message '$expected', got '$resp_msg'"));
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

  server_stop($setup->{pid_file});
  $self->assert_child_ok($pid);

  test_cleanup($setup, $ex);
}

sub radius_acct_aborted_xfer_bug3278 {
  my $self = shift;
  my $tmpdir = $self->{tmpdir};

  my $radius_user = 'proftpd';
  if ($ENV{RADIUS_USER}) {
    $radius_user = $ENV{RADIUS_USER};
  }

  my $radius_passwd = 'test';
  if ($ENV{RADIUS_PASSWD}) {
    $radius_passwd = $ENV{RADIUS_PASSWD};
  }

  my $radius_server = '127.0.0.1';
  if ($ENV{RADIUS_SERVER}) {
    $radius_server = $ENV{RADIUS_SERVER};
  }

  my $setup = test_setup($tmpdir, 'radius', $radius_user, $radius_passwd);

  my $config = {
    PidFile => $setup->{pid_file},
    ScoreboardFile => $setup->{scoreboard_file},
    SystemLog => $setup->{log_file},
    TraceLog => $setup->{log_file},
    Trace => 'auth:10 radius:20',

    IfModules => {
      'mod_delay.c' => {
        DelayEngine => 'off',
      },

      'mod_radius.c' => {
        RadiusEngine => 'on',
        RadiusLog => $setup->{log_file},
        RadiusAuthServer => "$radius_server:1812 testing123 5",
        RadiusAcctServer => "$radius_server:1813 testing123 5",
        RadiusUserInfo => "$setup->{uid} $setup->{gid} $setup->{home_dir} /bin/bash",
        RadiusGroupInfo => "$setup->{group} $setup->{user} $setup->{gid}",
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

  # Make sure that radiusd is running before running these tests, e.g.:
  #
  #  sudo /path/to/freeradius-dir/sbin/radiusd -X -f -xx

  # Fork child
  $self->handle_sigchld();
  defined(my $pid = fork()) or die("Can't fork: $!");
  if ($pid) {
    eval {
      # Allow for server startup
      sleep(1);

      my $client = ProFTPD::TestSuite::FTP->new('127.0.0.1', $port);
      $client->login($setup->{user}, $setup->{passwd});

      my $resp_code = $client->response_code();
      my $resp_msg = $client->response_msg();

      my $expected = 230;
      $self->assert($expected == $resp_code,
        test_msg("Expected response code $expected, got $resp_code"));

      $expected = "User $setup->{user} logged in";
      $self->assert($expected eq $resp_msg,
        test_msg("Expected response message '$expected', got '$resp_msg'"));

      my $conn = $client->stor_raw('test.txt');
      unless ($conn) {
        die("Failed to STOR test.txt: " . $client->response_code() . " " .
          $client->response_msg());
      }

      for (my $i = 0; $i < 1000; $i++) {
        my $buf = "ABCD" x 1024;
        $conn->write($buf, length($buf));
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

  server_stop($setup->{pid_file});
  $self->assert_child_ok($pid);

  test_cleanup($setup, $ex);
}

sub radius_userinfo_var_u {
  my $self = shift;
  my $tmpdir = $self->{tmpdir};

  my $radius_user = 'proftpd';
  if ($ENV{RADIUS_USER}) {
    $radius_user = $ENV{RADIUS_USER};
  }

  my $radius_passwd = 'test';
  if ($ENV{RADIUS_PASSWD}) {
    $radius_passwd = $ENV{RADIUS_PASSWD};
  }

  my $radius_server = '127.0.0.1';
  if ($ENV{RADIUS_SERVER}) {
    $radius_server = $ENV{RADIUS_SERVER};
  }

  my $setup = test_setup($tmpdir, 'radius', $radius_user, $radius_passwd);

  # Note: This UID/GID needs to match what's on the filesystem.
  my $uid = 1001;
  my $gid = 1001;

  my $config = {
    PidFile => $setup->{pid_file},
    ScoreboardFile => $setup->{scoreboard_file},
    SystemLog => $setup->{log_file},
    TraceLog => $setup->{log_file},
    Trace => 'auth:10 radius:20',

    IfModules => {
      'mod_delay.c' => {
        DelayEngine => 'off',
      },

      'mod_radius.c' => {
        RadiusEngine => 'on',
        RadiusLog => $setup->{log_file},
        RadiusAuthServer => "$radius_server:1812 testing123 5",
        RadiusUserInfo => "$uid $gid /home/%u /bin/bash",
        RadiusGroupInfo => "$setup->{group} $setup->{user} $gid",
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

  # Make sure that radiusd is running before running these tests, e.g.:
  #
  #  sudo /path/to/freeradius-dir/sbin/radiusd -X -f -xx

  # Fork child
  $self->handle_sigchld();
  defined(my $pid = fork()) or die("Can't fork: $!");
  if ($pid) {
    eval {
      # Allow for server startup
      sleep(1);

      my $client = ProFTPD::TestSuite::FTP->new('127.0.0.1', $port);
      $client->login($setup->{user}, $setup->{passwd});

      my $resp_code = $client->response_code();
      my $resp_msg = $client->response_msg();
      $client->quit();

      my $expected = 230;
      $self->assert($expected == $resp_code,
        test_msg("Expected response code $expected, got $resp_code"));

      $expected = "User $setup->{user} logged in";
      $self->assert($expected eq $resp_msg,
        test_msg("Expected '$expected', got '$resp_msg'"));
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

  server_stop($setup->{pid_file});
  $self->assert_child_ok($pid);

  test_cleanup($setup, $ex);
}

# Answer one RADIUS Access-Request, received on the given socket, with an
# Access-Accept containing the given attributes.
sub radius_send_access_accept {
  my $sock = shift;
  my $secret = shift;
  my $attrs = shift;

  my $sel = IO::Select->new($sock);
  unless ($sel->can_read(10)) {
    die("No RADIUS request received");
  }

  my $req;
  my $peer = $sock->recv($req, 4096);
  unless (defined($peer)) {
    die("Can't read RADIUS request: $!");
  }

  # Code, identifier, length, request authenticator
  my ($code, $id, $len, $req_auth) = unpack('C C n a16', $req);

  my $resp_hdr = pack('C C n', 2, $id, 20 + length($attrs));
  my $resp_auth = md5($resp_hdr . $req_auth . $attrs . $secret);

  unless ($sock->send($resp_hdr . $resp_auth . $attrs, 0, $peer)) {
    die("Can't send RADIUS response: $!");
  }
}

# Log in as a RADIUS user, answering the RADIUS request ourselves with an
# Access-Accept carrying the attributes returned by the given callback; the
# login must succeed.  The optional second callback checks the session log
# afterwards.
sub radius_userinfo_with_reply {
  my $self = shift;
  my $tmpdir = $self->{tmpdir};

  my $setup = shift;
  my $get_attrs = shift;

  # Rather than using a RADIUS server, we answer the request ourselves.

  my $radius_sock = IO::Socket::INET->new(
    LocalAddr => '127.0.0.1',
    Proto => 'udp',
  );
  unless ($radius_sock) {
    die("Can't create UDP socket: $!");
  }

  my $radius_port = $radius_sock->sockport();
  my $radius_secret = 'testing123';

  my $config = {
    PidFile => $setup->{pid_file},
    ScoreboardFile => $setup->{scoreboard_file},
    SystemLog => $setup->{log_file},
    TraceLog => $setup->{log_file},
    Trace => 'auth:10 radius:20',

    IfModules => {
      'mod_delay.c' => {
        DelayEngine => 'off',
      },

      'mod_radius.c' => {
        AuthOrder => 'mod_radius.c',
        RadiusEngine => 'on',
        RadiusLog => $setup->{log_file},
        RadiusAuthServer => "127.0.0.1:$radius_port $radius_secret 5",
        RadiusUserInfo => "\$(10:$setup->{uid}) \$(11:$setup->{gid}) $setup->{home_dir} /bin/bash",
        RadiusGroupInfo => "$setup->{group} $setup->{user} $setup->{gid}",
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
      $client->user($setup->{user});

      # Send PASS, and answer the RADIUS request which it causes.
      #
      # Note that we use the underlying Net::FTP directly to avoid some
      # of the wrapping we normally do.
      $client->{ftp}->command('PASS', $setup->{passwd});

      eval { radius_send_access_accept($radius_sock, $radius_secret,
        $get_attrs->($setup)) };
      if ($@) {
        $ex = $@;

        if ($ENV{TEST_VERBOSE}) {
          print STDERR "# Error sending custom RADIUS packet: $ex\n";
        }

        die($ex);
      }

      my ($resp_code, $resp_msg) = $client->read_response();

      my $expected = 230;
      $self->assert($expected == $resp_code,
        test_msg("Expected response code $expected, got $resp_code"));

      $expected = "User $setup->{user} logged in";
      $self->assert($expected eq $resp_msg,
        test_msg("Expected '$expected', got '$resp_msg'"));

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

  server_stop($setup->{pid_file});
  $self->assert_child_ok($pid);

  # Let the caller do any post-run examination of log files and such, rather
  # than cleaning things up here.
}

sub radius_userinfo_short_vsa {
  my $self = shift;
  my $tmpdir = $self->{tmpdir};
  my $setup = test_setup($tmpdir, 'radius');

  # The Vendor-Specific attribute has a length of 4, too short for a VSA, yet
  # its first four data bytes, running into the next attribute, read as the
  # default RadiusVendor ID of 4.

  my $ex;

  eval {
    radius_userinfo_with_reply($self, $setup,
      sub { pack('C8', 26, 4, 0, 0, 0, 4, 0, 0) });
  };
  if ($@) {
    $ex = $@ unless $ex;
  }

  test_cleanup($setup, $ex);
}

sub radius_userinfo_vsa {
  my $self = shift;
  my $tmpdir = $self->{tmpdir};
  my $setup = test_setup($tmpdir, 'radius');

  # Well-formed Vendor-Specific attributes (RadiusVendor ID 4) for the user ID
  # (VSA type 10) and group ID (VSA type 11) must still be found.

  my $ex;

  eval {
    my $vendor_id = 4;
    my $vsa_uid = 10;
    my $vsa_gid = 11;

    radius_userinfo_with_reply($self, $setup,
      sub {
        pack('C C N C C N', 26, 12, $vendor_id, $vsa_uid, 6, $setup->{uid}) .
        pack('C C N C C N', 26, 12, $vendor_id, $vsa_gid, 6, $setup->{gid});
      }
    );

    if (open(my $fh, "< $setup->{log_file}")) {
      my $ok = 0;

      while (my $line = <$fh>) {
        chomp($line);

        if ($ENV{TEST_VERBOSE}) {
          print STDERR "# $line\n";
        }

        if ($line =~ /Vendor-Specific Attribute 10 for user ID: $setup->{uid}/) {
          $ok = 1;
          last;
        }
      }

      close($fh);
      $self->assert($ok, test_msg("Did not expected RadiusLog message"));

    } else {
      die("Can't read $setup->{log_file}: $!");
    }
  };
  if ($@) {
    $ex = $@ unless $ex;
  };

  test_cleanup($setup, $ex);
}

1;
