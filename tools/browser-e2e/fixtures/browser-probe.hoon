::  browser-probe: ordinary Gall byte-service fixture for the libmesa
::  browser client's live Urbit gate (doc/26 §9 Gate D).  Install it on a
::  disposable test pier only; it implements no network protocol.
::
::    remote poke [%octs wid dat]: record it, and print one log line
::      "browser-probe delivery ~src wid sha256-hex" (digest in byte order).
::    Every log line is one cord, so the pretty-printer never wraps it.
::    remote poke [%octs 2 0xbeef]: rejected (crash), as crash-probe does.
::    our [%send ship payload]: poke [ship %browser-probe] with payload,
::      the reverse direction; the poke-ack is printed and recorded.
::    on-init publishes /small (24 B) and /large (4,115 B) with %grow,
::      as [%octs wid dat] nouns under mark %noun.
::
/+  default-agent
|%
+$  state-0
  $:  %0
      seen=(list [src=@p wid=@ud dat=@])
      acks=(list [=wire ok=?])
  ==
::  +pattern: the bytes of tools/browser-e2e/lib.mjs pattern(n, salt)
::
++  pattern
  |=  [n=@ud salt=@ud]
  ^-  @
  %+  rep  3
  %+  turn  (gulf 0 (dec n))
  |=(i=@ud (mod :(add (mul i 31) 7 (mul salt 13)) 256))
::  +digest: SHA-256 of wid bytes of dat, as hex in byte order
::
++  digest
  |=  [wid=@ud dat=@]
  ^-  @t
  (en:base16:mimes:html 32 (rev 3 32 (shay wid dat)))
--
=|  state=state-0
^-  agent:gall
|_  =bowl:gall
+*  this  .
    def  ~(. (default-agent this %.n) bowl)
++  on-init
  ^-  (quip card:agent:gall _this)
  ~&  (crip "browser-probe init {<our.bowl>}")
  :_  this
  :~  [%pass /publish %grow /small noun+[%octs 24 (pattern 24 5)]]
      [%pass /publish %grow /large noun+[%octs 4.115 (pattern 4.115 6)]]
  ==
++  on-save  !>(state)
++  on-load
  |=  old=vase
  ^-  (quip card:agent:gall _this)
  [~ this(state !<(state-0 old))]
++  on-poke
  |=  [=mark =vase]
  ^-  (quip card:agent:gall _this)
  ?:  &((team:title [our src]:bowl) ?=([%send @ *] q.vase))
    =/  [who=@p payload=*]  +.q.vase
    ~&  (crip "browser-probe send {<who>}")
    :_  this
    [%pass /send/(scot %p who) %agent [who %browser-probe] %poke %noun !>(payload)]~
  ?:  =([%octs 2 0xbeef] q.vase)
    ~&  (crip "browser-probe reject {<src.bowl>}")
    ~|  [%browser-probe-rejected src.bowl]
    !!
  ?.  ?=([%octs @ @] q.vase)
    ~&  (crip "browser-probe other {<src.bowl>} {<mark>}")
    [~ this(seen.state [[src.bowl 0 0] seen.state])]
  =/  [wid=@ud dat=@]  +.q.vase
  ~&  (crip "browser-probe delivery {<src.bowl>} {(a-co:co wid)} {(trip (digest wid dat))}")
  [~ this(seen.state [[src.bowl wid dat] seen.state])]
++  on-agent
  |=  [=wire =sign:agent:gall]
  ^-  (quip card:agent:gall _this)
  ?.  ?=(%poke-ack -.sign)
    (on-agent:def wire sign)
  ~&  (crip "browser-probe ack {(spud wire)} {?~(p.sign "ok" "nack")}")
  [~ this(acks.state [[wire ?=(~ p.sign)] acks.state])]
++  on-peek
  |=  =path
  ^-  (unit (unit cage))
  ?+  path  ~
    [%x %seen ~]  ``noun+!>(seen.state)
    [%x %acks ~]  ``noun+!>(acks.state)
  ==
++  on-watch  on-watch:def
++  on-leave  on-leave:def
++  on-arvo   on-arvo:def
++  on-fail   on-fail:def
--
