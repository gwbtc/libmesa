/+  default-agent
::  mesa-test-guest: the phase-6 exact-pass fixture provider
::  (investigation/phase6/fixtures/mesa-test.hoon) for the browser
::  client's live Urbit gate (doc/26 §9 Gate D).  Disposable test piers
::  only; this stands in for a chain and verifies no ledger.
::
::  $oracle: [ship life pass fief-index].  The static row is the Gate B
::  fixed-seed browser identity (seed sha256("libmesa browser e2e
::  browser")).  [%allow ship pass] from our own ship appends a life-1
::  row, so a run can allowlist the exact pass of an identity it just
::  minted.  A pass not named here is rejected.
::
=/  oracle=(list [who=@p lyfe=@ud pas=@ux fef=@ud])
  :~
    [~radsud-simfed-moctes-hadtun--dabmus-bacfyl-livleb-hodtyc 1 0x747.3657.42d6.1736.56d1.e015.809a.4837.3426.cb23.4dc7.57a9.77aa.2e5c.2099.1f25.d291.de50.20bf.6b6b.8f8b.554b.0c9a.4837.3426.cb23.4dc7.57a9.77aa.2e5c.2099.1f25.d291.de50.20bf.6b6b.8f8b.554b.0c63 0]
  ==
=>  |%
    ::  +dbg: this fixture's traces print only when this is yes
    ::
    ++  dbg  ^-(? &)
    ::  +verify: the whole oracle.  ~ means "reject".
    ::
    ++  verify
      |=  [oracle=(list [who=@p lyfe=@ud pas=@ux fef=@ud]) who=@p =pass]
      ^-  (unit point:jael)
      ::  the pass must still be a well-formed suite-%c pass: that
      ::  much is generic kernel format, not domain knowledge
      ::
      =/  cic  (com:nu:cric:crypto pass)
      ?.  ?=(%c suite.+<.cic)  ~
      =/  hit
        %+  skim  oracle
        |=  [w=@p * p=@ux *]
        &(=(w who) =(p `@ux`pass))
      ?~  hit  ~
      =*  row  i.hit
      :-  ~
      :*  rift=0
          life=lyfe.row
          keys=(my [lyfe.row num:ex:cic pass]~)
          sponsor=`(end 4 who)
          fief=~
      ==
    --
=|  pending=(list [dom=@tas ship=@p pass=@])
=|  extra=(list [who=@p lyfe=@ud pas=@ux fef=@ud])
=/  mode=?(%hold %accept %reject)  %accept
^-  agent:gall
|_  =bowl:gall
+*  this  .
    def   ~(. (default-agent this %.n) bowl)
++  on-init
  ^-  (quip card:agent:gall _this)
  :_  this
  [%pass /anex %arvo %j %anex /writs]~
++  on-poke
  |=  [=mark =vase]
  ^-  (quip card:agent:gall _this)
  ?>  (team:title [our src]:bowl)
  ?>  ?=(%noun mark)
  ::  [%allow ship pass]: allowlist one more exact life-1 pass
  ::
  ?:  ?=([%allow @ @] q.vase)
    =/  [who=@p pas=@ux]  +.q.vase
    ~&  [%test-pki %allow who]
    [~ this(extra [[who 1 pas 0] extra])]
  ?:  ?=([%mode @] q.vase)
    =/  next  ;;(?(%hold %accept %reject) +.q.vase)
    ~&  [%test-pki %mode next]
    :_  this(mode next)
    ?:  |(?=(~ pending) =(%hold next))  ~
    [%pass /verify %arvo %b %wait (add now.bowl ~s1)]~
  ::  [%snob ship]: withdraw our vouch for a verified ship, as a real
  ::  domain does when the ship's identity moves on-chain.  jael keeps
  ::  the point and ames soft-blocks the peer and solicits a fresh
  ::  attestation; the next %jael-writ for it answers from the table
  ::  as usual, and its %full lifts the block.
  ::
  ?:  ?=([%snob @] q.vase)
    =/  who  ;;(@p +.q.vase)
    ~&  [%test-pki %snob who]
    :_  this
    [%give %fact ~[/writs] %snob-notice !>([dap.bowl who])]~
  ::  [%self-verdict ship pass]: model the userspace domain agent
  ::  publishing its own newly-authorized point before %helm-rekey
  ::  activates the corresponding private ring.
  ::
  ?:  ?=([%self-verdict @ @] q.vase)
    =/  [who=@p =pass]  +.q.vase
    =/  res=(unit point:jael)  (verify (weld oracle extra) who pass)
    ~&  [%test-pki %self-verdict who ?=(^ res)]
    :_  this
    [%give %fact ~[/writs] %verdict !>([dap.bowl who res])]~
  ?.  ?=([%jael-writ @ @ *] q.vase)
    [~ this]
  =/  task  ;;([tag=@tas dom=@tas ship=@p pass=@] q.vase)
  =/  req=[dom=@tas ship=@p pass=@]  [dom.task ship.task pass.task]
  ?:  (lien pending |=(old=[dom=@tas ship=@p pass=@] =(old req)))
    [~ this]
  =/  wen=@da  (add now.bowl ~s1)
  ~?  dbg  [%test-pki %queued ship.task]
  :_  this(pending (weld pending ~[req]))
  ?:  &(?=(~ pending) !=(%hold mode))
    [%pass /verify %arvo %b %wait wen]~
  ~
++  on-watch
  |=  =path
  ^-  (quip card:agent:gall _this)
  ?>  =(/writs path)
  `this
++  on-arvo
  |=  [=wire sign=sign-arvo]
  ^-  (quip card:agent:gall _this)
  ?.  =(/verify wire)
    (on-arvo:def wire sign)
  ?>  ?=(%wake +<.sign)
  ?:  =(%hold mode)  [~ this]
  ?~  pending
    [~ this]
  =/  req  i.pending
  =/  res=(unit point:jael)  ?:(=(%reject mode) ~ (verify (weld oracle extra) ship.req pass.req))
  ~?  dbg  [%test-pki %response ship.req ?=(^ res)]
  =/  fact=card:agent:gall
    [%give %fact ~[/writs] %verdict !>([dom.req ship.req res])]
  :_  this(pending t.pending)
  ?:  ?=(~ t.pending)
    [fact]~
  :~  fact
      [%pass /verify %arvo %b %wait (add now.bowl ~s1)]
  ==
++  on-save   !>(extra)
++  on-load
  |=  old=vase
  ^-  (quip card:agent:gall _this)
  [~ this(extra !<((list [who=@p lyfe=@ud pas=@ux fef=@ud]) old))]
++  on-leave  on-leave:def
++  on-agent  on-agent:def
++  on-peek   on-peek:def
++  on-fail   on-fail:def
--
