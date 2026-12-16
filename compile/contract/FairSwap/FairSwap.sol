// SPDX-License-Identifier: MIT
pragma solidity ^0.8.25;

interface ISwapToken {
    function transferFrom(address, address, uint256) external returns (bool);
    function transfer(address, uint256) external returns (bool);
}

// pvTLC: one sharing by A under 2-of(B,t-of(W)), followed by B's lock.
// A valid release verifies the witness and exchanges both assets atomically.
contract FairSwap {
    // BLS12-381 scalar field. EIP-2537 encodes each base field coordinate
    // as two big-endian words. G1 = (x,y), G2 = (x.c0,x.c1,y.c0,y.c1).
    uint256 constant Q = 0x73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000001;
    struct Sharing {
        bytes32[4][] C;
        bytes32[4][] Cp;
        bytes32[8] tag;
        bytes32[8] tagCommit;
        uint256 shat;
        uint256[] responses;
    }
    struct Terms {
        address counterparty;
        address[2] tokens;
        uint256[2] amounts;
        address[] watchers;
        uint256 t;
        uint256 deadline1;
        uint256 deadline2;
        uint8 mode; // 0: SSS exact, 1: LSSS exact, 2: SSS dual, 3: LSSS dual
    }
    struct Session {
        address[2] parties;
        address[2] tokens;
        uint256[2] amounts;
        uint256 watcherCount;
        uint256 t;
        uint256 deadline1;
        uint256 deadline2;
        uint8 mode;
        uint8 state; // 0: waiting, 1: active, 2: recovery, 3: success, 4: failure, 5: funding
        bool[2] funded;
        bytes32 ctx;
        bytes32[8] tag;
        bytes32 watcherRoot;
        mapping(uint256 => uint256) opened; // One bitmap word per 256 watcher rows.
    }
    struct RowProof {
        bytes32[4] ciphertext;
        bytes32[] siblings;
    }
    mapping(address => bytes32[4]) internal registeredKeys;
    mapping(address => bool) public registered;
    mapping(uint256 => Session) internal sessions;
    event Created(uint256 indexed id);
    // Archive before lock. C[0] belongs to B and C[i+1] belongs to watchers[i].
    event RecoveryData(uint256 indexed id, address[] watchers, bytes32[4][] ciphertexts, bytes32 watcherRoot);
    event Released(uint256 indexed id, address submitter, bytes32[4] point);
    event WatcherOpened(uint256 indexed id, uint256 indexed row, bytes32[4] point);
    event Settled(uint256 indexed id, bool success);

    function keys(address participant) external view returns (bytes32[4] memory) {
        return registeredKeys[participant];
    }
    function register(bytes32[4] calldata pk) external {
        require(!registered[msg.sender] && (pk[0] | pk[1] | pk[2] | pk[3]) != 0, "invalid registration");
        _mul(pk, 1);
        registered[msg.sender] = true;
        registeredKeys[msg.sender] = pk;
    }
    function sessionId(address initiator, uint256 nonce) public pure returns (uint256) {
        return uint256(keccak256(abi.encode(initiator, nonce)));
    }
    function previewContext(address initiator, uint256 nonce, Terms calldata terms) public view returns (bytes32) {
        bytes memory data = abi.encode("PVGSS-TLC-CTX-BLS12-381-v1", address(this), block.chainid,
            sessionId(initiator, nonce), initiator, terms.counterparty, terms.tokens, terms.amounts,
            terms.t, terms.deadline1, terms.deadline2, terms.mode);
        bytes32[4] storage key = registeredKeys[terms.counterparty];
        data = abi.encodePacked(data, terms.counterparty, key);
        for (uint256 i; i < terms.watchers.length; ++i) {
            bytes32[4] storage k = registeredKeys[terms.watchers[i]];
            data = abi.encodePacked(data, terms.watchers[i], k);
        }
        return sha256(data);
    }
    function context(uint256 id) public view returns (bytes32) {
        require(sessions[id].parties[0] != address(0), "unknown session");
        return sessions[id].ctx;
    }
    function watcherRoot(uint256 id) external view returns (bytes32) {
        require(sessions[id].parties[0] != address(0), "unknown session");
        return sessions[id].watcherRoot;
    }
    function _challenge(Session storage s, Terms calldata terms, Sharing calldata p) internal view returns (uint256) {
        // One transcript buffer, with exactly the original packed word order.
        uint256 m = p.C.length;
        bytes32[] memory words = new bytes32[](12 * m + 16);
        for (uint256 i; i < m; ++i) {
            bytes32[4] storage k = registeredKeys[i == 0 ? terms.counterparty : terms.watchers[i-1]];
            for (uint256 j; j < 4; ++j) {
                uint256 pos = 4*i + j;
                words[pos] = k[j];
                words[4*m + pos] = p.C[i][j];
                words[8*m + 8 + pos] = p.Cp[i][j];
            }
        }
        for (uint256 j; j < 8; ++j) {
            words[8*m + j] = p.tag[j];
            words[12*m + 8 + j] = p.tagCommit[j];
        }
        return uint256(sha256(abi.encodePacked("PVGSS-TLC-BLS12-381-v1", s.ctx, words))) % Q;
    }
    function commit(uint256 nonce, Terms calldata terms, Sharing calldata p) external returns (uint256 id) {
        require(terms.counterparty != msg.sender && registered[terms.counterparty], "invalid parties");
        require(terms.t > 0 && terms.t <= terms.watchers.length && terms.mode < 4, "invalid policy");
        require(terms.deadline1 > block.timestamp && terms.deadline2 > terms.deadline1, "invalid deadlines");
        require(terms.tokens[0] != address(0) && terms.tokens[1] != address(0) && terms.amounts[0] > 0 && terms.amounts[1] > 0, "invalid assets");
        id = sessionId(msg.sender, nonce);
        Session storage s = sessions[id];
        require(s.parties[0] == address(0), "session exists");
        s.parties = [msg.sender, terms.counterparty]; s.tokens = terms.tokens; s.amounts = terms.amounts;
        s.t = terms.t; s.mode = terms.mode; s.deadline1 = terms.deadline1; s.deadline2 = terms.deadline2;
        s.watcherCount = terms.watchers.length;
        for (uint256 i; i < terms.watchers.length; ++i) {
            address watcher = terms.watchers[i];
            require(watcher != msg.sender && registered[watcher], "invalid watcher");
            require(watcher != terms.counterparty, "duplicate role");
            for (uint256 j; j < i; ++j) require(watcher != terms.watchers[j], "duplicate role");
        }
        s.ctx = previewContext(msg.sender, nonce, terms);
        uint256 m = terms.watchers.length + 1;
        require(p.C.length == m && p.Cp.length == m && p.responses.length == m && p.shat < Q, "invalid dimensions");
        uint256 c = _challenge(s, terms, p);
        for (uint256 i; i < m; ++i) {
            require(p.responses[i] < Q, "noncanonical response");
            bytes32[4] memory r = _msm(p.C[i], c, registeredKeys[i == 0 ? terms.counterparty : terms.watchers[i-1]], p.responses[i]);
            require(_equal(r, p.Cp[i]), "ciphertext proof");
        }
        bytes memory seedData = abi.encodePacked("PVGSS-TLC-DUAL-BLS12-381-v1", s.ctx, c, p.shat, p.responses);
        _testShares(p.responses, s.t, p.shat, s.mode >= 2, sha256(seedData));
        bytes32[4] memory g = _generator();
        // Negate the scalars in Fr, avoiding 381-bit base-field subtraction.
        require(_pair(abi.encode(g, p.tagCommit, _mul(g, Q-c), p.tag,
            _mul(g, Q-p.shat), _generator2())), "root proof");
        s.tag = p.tag;
        s.watcherRoot = _watcherRoot(s.ctx, terms.watchers, p.C);
        emit RecoveryData(id, terms.watchers, p.C, s.watcherRoot);
        s.funded[0] = true; s.state = 5;
        require(ISwapToken(s.tokens[0]).transferFrom(msg.sender,address(this),s.amounts[0]), "escrow failed");
        s.state = 0;
        emit Created(id);
    }
    function lock(uint256 id) external {
        Session storage s = sessions[id];
        require(msg.sender == s.parties[1] && s.state == 0 && s.funded[0] && !s.funded[1] && block.timestamp < s.deadline1, "lock closed");
        s.funded[1] = true; s.state = 5;
        require(ISwapToken(s.tokens[1]).transferFrom(msg.sender,address(this),s.amounts[1]), "escrow failed");
        s.state = 1;
    }
    function release(uint256 id, bytes32[4] calldata witness) external {
        Session storage s = sessions[id]; _party(s,msg.sender);
        require((s.state == 1 || s.state == 2) && block.timestamp < s.deadline2, "release closed");
        require(_pair(abi.encode(witness, _generator2(), _negativeGenerator(), s.tag)), "wrong witness");
        emit Released(id,msg.sender,witness);
        _settle(id,s,true);
    }
    function complain(uint256 id) external {
        Session storage s=sessions[id];
        require(msg.sender==s.parties[1] && s.state==1, "invalid complaint");
        require(block.timestamp>=s.deadline1 && block.timestamp<s.deadline2, "complaint closed");
        s.state=2;
    }
    // The fixed-size leaf encoding is distinct from a 64-byte internal node.
    function _leaf(bytes32 ctx, uint256 row, address watcher, bytes32[4] calldata c) private pure returns (bytes32) {
        return keccak256(abi.encode(ctx, row, watcher, c));
    }
    function _watcherRoot(bytes32 ctx, address[] calldata watchers, bytes32[4][] calldata c) private pure returns (bytes32) {
        uint256 width = watchers.length;
        bytes32[] memory level = new bytes32[](width);
        for (uint256 i; i < width; ++i) level[i] = _leaf(ctx, i+1, watchers[i], c[i+1]);
        while (width > 1) {
            for (uint256 i; i < width; i += 2) {
                bytes32 right = i+1 < width ? level[i+1] : level[i];
                level[i/2] = keccak256(abi.encode(level[i], right));
            }
            width = (width + 1) / 2;
        }
        return level[0];
    }
    function _checkRow(Session storage s, uint256 row, RowProof calldata proof) private view {
        uint256 width = s.watcherCount;
        require(row > 0 && row <= width, "invalid row");
        uint256 pos = row - 1;
        bytes32 node = _leaf(s.ctx, row, msg.sender, proof.ciphertext);
        for (uint256 i; i < proof.siblings.length; ++i) {
            require(width > 1, "extra sibling");
            bytes32 sibling = proof.siblings[i];
            if (pos % 2 == 0) {
                if (pos + 1 == width) require(sibling == node, "padding");
                node = keccak256(abi.encode(node, sibling));
            } else {
                node = keccak256(abi.encode(sibling, node));
            }
            pos /= 2;
            width = (width + 1) / 2;
        }
        require(width == 1 && node == s.watcherRoot, "invalid watcher proof");
    }
    function submitWatcherShare(uint256 id, uint256 row, bytes32[4] calldata k, bytes32[4] calldata a, bytes32[4] calldata b, uint256 z, RowProof calldata proof) external {
        Session storage s=sessions[id];
        require(s.state==2 && block.timestamp<s.deadline2, "recovery closed");
        _checkRow(s, row, proof);
        uint256 word = (row - 1) >> 8;
        uint256 bit = uint256(1) << ((row - 1) & 255);
        require(s.opened[word] & bit == 0, "already opened");
        require(z<Q,"noncanonical response");
        bytes32[4] calldata c=proof.ciphertext; bytes32[4] storage pk=registeredKeys[msg.sender];
        bytes32[4] memory g = _generator();
        uint256 challenge = uint256(sha256(abi.encodePacked("PVGSS-TLC-OPEN-BLS12-381-v1",
            s.ctx, row, g, k, pk, c, a, b))) % Q;
        // Recover each commitment with a single two-term MSM.
        require(_equal(a, _msm(g, z, pk, Q-challenge)), "opening key proof");
        require(_equal(b, _msm(k, z, c, Q-challenge)), "opening share proof");
        s.opened[word] |= bit;
        emit WatcherOpened(id,row,k);
    }
    function isOpened(uint256 id,uint256 row) external view returns (bool) {
        if (row == 0) return false;
        uint256 bit = uint256(1) << ((row - 1) & 255);
        return sessions[id].opened[(row - 1) >> 8] & bit != 0;
    }
    function status(uint256 id) external view returns (uint8,bool[2] memory) {return (sessions[id].state,sessions[id].funded);}
    function refund(uint256 id) external {
        Session storage s=sessions[id]; _party(s,msg.sender);
        require(s.state<3 && block.timestamp>=s.deadline2,"refund closed");
        _settle(id,s,false);
    }
    function cancel(uint256 id) external {
        Session storage s=sessions[id];
        require(msg.sender==s.parties[0] && s.state==0 && s.funded[0] && !s.funded[1],"cannot cancel");
        _settle(id,s,false);
    }
    function _settle(uint256 id,Session storage s,bool success) internal {
        s.state=success?3:4;
        for (uint256 i; i<2; ++i) if(s.funded[i]) {
            require(ISwapToken(s.tokens[i]).transfer(s.parties[success?1-i:i],s.amounts[i]),"settlement failed");
        }
        emit Settled(id,success);
    }
    function _party(Session storage s,address who) internal view returns(uint256) {
        require(who==s.parties[0] || who==s.parties[1],"not a party"); return who==s.parties[0]?0:1;
    }
    function _testShares(uint256[] calldata h,uint256 t,uint256 root,bool dual,bytes32 seed) internal view {
        uint256 n=h.length-1;
        if (!dual) {
            // The watcher abscissae are 1..n. Interpolation at 0 must give
            // 2*h_B-root. These n+1 evaluations fit a polynomial of degree
            // < t iff all t-th forward differences vanish modulo Q.
            uint256[] memory d = h;
            d[0] = addmod(mulmod(2,h[0],Q),Q-root,Q);
            for (uint256 level; level < t; ++level) {
                uint256 end = n - level;
                for (uint256 i; i < end; ++i) {
                    d[i] = addmod(d[i+1], Q-d[i], Q);
                }
            }
            for (uint256 i; i <= n-t; ++i) require(d[i] == 0, "inconsistent sharing");
            return;
        }
        uint256[] memory w=new uint256[](n); for(uint256 i;i<n;++i) w[i]=h[i+1];
        require(root==addmod(mulmod(2,h[0],Q),Q-_interpolate(w,t,0),Q), "root response");
        if(n>t) {
            uint256[] memory factorial=new uint256[](n); factorial[0]=1;
            for(uint256 i=1;i<n;++i) factorial[i]=mulmod(factorial[i-1],i,Q);
            uint256[] memory f=new uint256[](n-t);
            for(uint256 j;j<f.length;++j) f[j]=uint256(sha256(abi.encodePacked("PVGSS-DUAL-NODE-BLS12-381-v1",seed,uint32(1),uint32(j))))%Q;
            uint256 sum;
            for(uint256 i;i<n;++i) {
                uint256 value;
                for(uint256 j=f.length;j>0;--j) value=addmod(mulmod(value,i+1,Q),f[j-1],Q);
                uint256 den=mulmod(factorial[i],factorial[n-1-i],Q); if((n-1-i)%2==1) den=Q-den;
                sum=addmod(sum,mulmod(w[i],mulmod(value,_inverse(den),Q),Q),Q);
            }
            require(sum==0,"inconsistent dual sharing");
        }
    }
    function _interpolate(uint256[] memory w,uint256 t,uint256 x) internal view returns(uint256 out) {
        for(uint256 i;i<t;++i) {
            uint256 num=1; uint256 den=1;
            for(uint256 j;j<t;++j) if(i!=j) {
                num=mulmod(num,addmod(x,Q-(j+1),Q),Q);
                den=mulmod(den,addmod(i+1,Q-(j+1),Q),Q);
            }
            out=addmod(out,mulmod(w[i],mulmod(num,_inverse(den),Q),Q),Q);
        }
    }
    function _inverse(uint256 x) internal view returns(uint256 r) {
        require(x!=0,"zero divisor"); uint256[6] memory input=[uint256(32),32,32,x,Q-2,Q]; uint256[1] memory out;
        bool ok; assembly {ok:=staticcall(gas(),5,input,192,out,32)} require(ok,"inverse failed"); return out[0];
    }
    function _equal(bytes32[4] memory a, bytes32[4] memory b) internal pure returns (bool) {
        return a[0] == b[0] && a[1] == b[1] && a[2] == b[2] && a[3] == b[3];
    }

    // EIP-2537 G1MSM checks subgroup membership for every point. Check
    // output sizes too, since calling an absent precompile can return success.
    function _g1msm(bytes memory input) internal view returns (bytes32[4] memory) {
        (bool ok, bytes memory result) = address(0x0c).staticcall(input);
        require(ok && result.length == 128, "BLS G1MSM failed");
        return abi.decode(result, (bytes32[4]));
    }
    function _mul(bytes32[4] memory a, uint256 k) internal view returns (bytes32[4] memory) {
        return _g1msm(abi.encode(a, k));
    }
    function _msm(bytes32[4] memory a, uint256 k, bytes32[4] memory b, uint256 l) internal view returns (bytes32[4] memory) {
        return _g1msm(abi.encode(a, k, b, l));
    }
    function _pair(bytes memory input) internal view returns (bool) {
        (bool ok, bytes memory result) = address(0x0f).staticcall(input);
        return ok && result.length == 32 && abi.decode(result, (uint256)) == 1;
    }

    // Standard BLS12-381 generators from EIP-2537.
    function _generator() internal pure returns (bytes32[4] memory) {
        return [
            bytes32(hex"0000000000000000000000000000000017f1d3a73197d7942695638c4fa9ac0f"),
            hex"c3688c4f9774b905a14e3a3f171bac586c55e83ff97a1aeffb3af00adb22c6bb",
            hex"0000000000000000000000000000000008b3f481e3aaa0f1a09e30ed741d8ae4",
            hex"fcf5e095d5d00af600db18cb2c04b3edd03cc744a2888ae40caa232946c5e7e1"
        ];
    }
    function _negativeGenerator() internal pure returns (bytes32[4] memory g) {
        g = _generator();
        // Precomputed p - y(G1) for the release pairing.
        g[2] = hex"00000000000000000000000000000000114d1d6855d545a8aa7d76c8cf2e21f2";
        g[3] = hex"67816aef1db507c96655b9d5caac42364e6f38ba0ecb751bad54dcd6b939c2ca";
    }
    function _generator2() internal pure returns (bytes32[8] memory) {
        return [
            bytes32(hex"00000000000000000000000000000000024aa2b2f08f0a91260805272dc51051"),
            hex"c6e47ad4fa403b02b4510b647ae3d1770bac0326a805bbefd48056c8c121bdb8",
            hex"0000000000000000000000000000000013e02b6052719f607dacd3a088274f65",
            hex"596bd0d09920b61ab5da61bbdc7f5049334cf11213945d57e5ac7d055d042b7e",
            hex"000000000000000000000000000000000ce5d527727d6e118cc9cdc6da2e351a",
            hex"adfd9baa8cbdd3a76d429a695160d12c923ac9cc3baca289e193548608b82801",
            hex"000000000000000000000000000000000606c4a02ea734cc32acd2b02bc28b99",
            hex"cb3e287e85a763af267492ab572e99ab3f370d275cec1da1aaa9075ff05f79be"
        ];
    }
}
