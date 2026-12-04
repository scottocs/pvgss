// SPDX-License-Identifier: MIT
pragma solidity ^0.8.25;

interface ISwapToken {
    function transferFrom(address, address, uint256) external returns (bool);
    function transfer(address, uint256) external returns (bool);
}

// Application experiment, kept separate from Dex.sol's share-opening baseline.
// Policy: 2-of(A,B,t-of(W)). Both GSS representations realize this same space.
contract FairSwap {
    uint256 constant P = 21888242871839275222246405745257275088696311157297823662689037894645226208583;
    uint256 constant Q = 21888242871839275222246405745257275088548364400416034343698204186575808495617;
    struct G1Point { uint256 X; uint256 Y; }
    struct G2Point { uint256[2] X; uint256[2] Y; }
    struct Sharing {
        G1Point[] C;
        G1Point[] Cp;
        G2Point tag;
        G2Point tagCommit;
        uint256 shat;
        uint256[] responses;
    }
    struct Session {
        address[2] parties;
        address[2] tokens;
        uint256[2] amounts;
        address[] participants;
        uint256 t;
        uint256 deadline1;
        uint256 deadline2;
        uint8 mode; // 0: SSS exact, 1: LSSS exact, 2: SSS dual, 3: LSSS dual
        uint8 state; // 0: pending, 1: active, 2: complained, 3: success, 4: failure
        uint8 missing;
        bool[2] committed;
        bool[2] released;
        G2Point[2] tags;
        G1Point[2] witnesses;
        mapping(uint256 => G1Point[]) ciphertexts;
        mapping(uint256 => bool) watcherOpened;
        mapping(uint256 => G1Point) watcherShares;
    }
    mapping(address => G1Point) public keys;
    mapping(address => bool) public registered;
    mapping(uint256 => Session) internal sessions;
    uint256 public nextSession;
    event Created(uint256 indexed id);
    event Released(uint256 indexed id, uint256 indexed owner, address submitter, uint256 X, uint256 Y);
    event WatcherOpened(uint256 indexed id, uint256 indexed row, uint256 X, uint256 Y);
    event Settled(uint256 indexed id, bool success);

    function register(G1Point calldata pk) external {
        require(!registered[msg.sender] && (pk.X != 0 || pk.Y != 0), "invalid registration");
        _mul(pk, 1); // canonical on-curve G1 validation (cofactor one)
        registered[msg.sender] = true;
        keys[msg.sender] = pk;
    }
    function createSession(address counterparty, address[2] calldata tokens, uint256[2] calldata amounts,
        address[] calldata watchers, uint256 t, uint8 mode) external returns (uint256 id) {
        require(counterparty != msg.sender && registered[msg.sender] && registered[counterparty], "invalid parties");
        require(t > 0 && t <= watchers.length && mode < 4, "invalid policy");
        require(tokens[0] != address(0) && tokens[1] != address(0) && amounts[0] > 0 && amounts[1] > 0, "invalid assets");
        id = nextSession++;
        Session storage s = sessions[id];
        s.parties = [msg.sender, counterparty]; s.tokens = tokens; s.amounts = amounts;
        s.t = t; s.mode = mode;
        s.deadline1 = block.timestamp + 3600; s.deadline2 = block.timestamp + 7200;
        s.participants.push(msg.sender); s.participants.push(counterparty);
        for (uint256 i; i < watchers.length; ++i) {
            require(registered[watchers[i]], "unregistered watcher");
            for (uint256 j; j < s.participants.length; ++j) require(watchers[i] != s.participants[j], "duplicate role");
            s.participants.push(watchers[i]);
        }
        emit Created(id);
    }
    function context(uint256 id, uint256 owner) public view returns (bytes32) {
        Session storage s = sessions[id];
        require(owner < 2 && s.participants.length > 0, "unknown session");
        bytes memory data = abi.encode(address(this), block.chainid, id, s.parties[owner], s.parties,
            s.tokens, s.amounts, s.t, s.deadline1, s.deadline2, s.mode);
        for (uint256 i; i < s.participants.length; ++i) {
            G1Point storage k = keys[s.participants[i]];
            data = abi.encodePacked(data, s.participants[i], k.X, k.Y);
        }
        return sha256(data);
    }
    function _challenge(uint256 id, uint256 owner, Sharing calldata p) internal view returns (uint256) {
        Session storage s = sessions[id];
        bytes memory data = abi.encodePacked("PVGSS-SWAP-v1", context(id, owner));
        for (uint256 i; i < s.participants.length; ++i) {
            G1Point storage k = keys[s.participants[i]];
            data = abi.encodePacked(data, k.X, k.Y);
        }
        for (uint256 i; i < p.C.length; ++i) data = abi.encodePacked(data, p.C[i].X, p.C[i].Y);
        data = abi.encodePacked(data, p.tag.X, p.tag.Y);
        for (uint256 i; i < p.Cp.length; ++i) data = abi.encodePacked(data, p.Cp[i].X, p.Cp[i].Y);
        return uint256(sha256(abi.encodePacked(data, p.tagCommit.X, p.tagCommit.Y))) % Q;
    }
    function commit(uint256 id, Sharing calldata p) external {
        Session storage s = sessions[id]; uint256 owner = _party(s, msg.sender);
        require(s.state == 0 && !s.committed[owner] && block.timestamp < s.deadline1, "commit closed");
        uint256 m = s.participants.length;
        require(p.C.length == m && p.Cp.length == m && p.responses.length == m && p.shat < Q, "invalid dimensions");
        uint256 c = _challenge(id, owner, p);
        for (uint256 i; i < m; ++i) {
            require(p.responses[i] < Q, "noncanonical response");
            G1Point memory r = _add(_mul(p.C[i], c), _mul(keys[s.participants[i]], p.responses[i]));
            require(r.X == p.Cp[i].X && r.Y == p.Cp[i].Y, "ciphertext proof");
        }
        bytes memory seedData = abi.encodePacked("PVGSS-SWAP-DUAL-v1", context(id, owner), c, p.shat);
        for (uint256 i; i < m; ++i) seedData = abi.encodePacked(seedData, p.responses[i]);
        _testShares(p.responses, s.t, p.shat, s.mode >= 2, sha256(seedData));
        G1Point[] memory a = new G1Point[](3); G2Point[] memory b = new G2Point[](3);
        a[0] = G1Point(1,2); b[0] = p.tagCommit;
        a[1] = _neg(_mul(G1Point(1,2), c)); b[1] = p.tag;
        a[2] = _neg(_mul(G1Point(1,2), p.shat)); b[2] = _generator2();
        require(_pair(a,b), "root proof");
        s.tags[owner] = p.tag;
        for (uint256 i; i < m; ++i) s.ciphertexts[owner].push(p.C[i]);
        s.committed[owner] = true;
        if (s.committed[0] && s.committed[1]) s.state = 1;
        require(ISwapToken(s.tokens[owner]).transferFrom(msg.sender,address(this),s.amounts[owner]), "escrow failed");
    }
    function release(uint256 id, uint256 owner, G1Point calldata witness) external {
        Session storage s = sessions[id]; _party(s,msg.sender);
        require((s.state == 1 || s.state == 2) && owner < 2 && !s.released[owner] && block.timestamp < s.deadline2, "release closed");
        G1Point[] memory a = new G1Point[](2); G2Point[] memory b = new G2Point[](2);
        a[0]=witness; b[0]=_generator2(); a[1]=G1Point(1,P-2); b[1]=s.tags[owner];
        require(_pair(a,b), "wrong witness");
        s.witnesses[owner]=witness; s.released[owner]=true;
        emit Released(id,owner,msg.sender,witness.X,witness.Y);
    }
    function complain(uint256 id) external {
        Session storage s=sessions[id]; uint256 owner=_party(s,msg.sender);
        require(s.state==1 && s.released[owner] && !s.released[1-owner], "invalid complaint");
        require(block.timestamp>=s.deadline1 && block.timestamp<s.deadline2, "complaint closed");
        s.state=2; s.missing=uint8(1-owner);
    }
    function submitWatcherShare(uint256 id, uint256 row, G1Point calldata k, G1Point calldata a, G1Point calldata b, uint256 z) external {
        Session storage s=sessions[id];
        require(s.state==2 && block.timestamp<s.deadline2, "recovery closed");
        require(row>=2 && row<s.participants.length && s.participants[row]==msg.sender && !s.watcherOpened[row], "invalid watcher");
        require(z<Q,"noncanonical response");
        G1Point storage c=s.ciphertexts[s.missing][row]; G1Point storage pk=keys[msg.sender];
        uint256 challenge=uint256(sha256(abi.encodePacked("PVGSS-SWAP-OPEN-v1",context(id,s.missing),row,
            uint256(1),uint256(2),k.X,k.Y,pk.X,pk.Y,c.X,c.Y,a.X,a.Y,b.X,b.Y)))%Q;
        G1Point memory left=_mul(G1Point(1,2),z); G1Point memory right=_add(a,_mul(pk,challenge));
        require(left.X==right.X && left.Y==right.Y,"opening key proof");
        left=_mul(k,z); right=_add(b,_mul(c,challenge));
        require(left.X==right.X && left.Y==right.Y,"opening share proof");
        s.watcherOpened[row]=true; s.watcherShares[row]=k;
        emit WatcherOpened(id,row,k.X,k.Y);
    }
    function watcherShare(uint256 id,uint256 row) external view returns (bool,G1Point memory) {
        return (sessions[id].watcherOpened[row],sessions[id].watcherShares[row]);
    }
    function status(uint256 id) external view returns (uint8,bool[2] memory) {return (sessions[id].state,sessions[id].released);}
    function determine(uint256 id) external {
        Session storage s=sessions[id]; _party(s,msg.sender);
        require(s.state<3,"terminal session");
        bool success=s.released[0] && s.released[1];
        require(success || block.timestamp>=s.deadline2,"witness missing");
        s.state=success?3:4;
        for (uint256 i; i<2; ++i) if(s.committed[i]) {
            require(ISwapToken(s.tokens[i]).transfer(s.parties[success?1-i:i],s.amounts[i]),"settlement failed");
        }
        emit Settled(id,success);
    }
    function cancel(uint256 id) external {
        Session storage s=sessions[id]; uint256 owner=_party(s,msg.sender);
        require(s.state==0 && s.committed[owner] && !s.committed[1-owner],"cannot cancel");
        s.state=4;
        require(ISwapToken(s.tokens[owner]).transfer(msg.sender,s.amounts[owner]),"refund failed");
        emit Settled(id,false);
    }
    function _party(Session storage s,address who) internal view returns(uint256) {
        require(who==s.parties[0] || who==s.parties[1],"not a party"); return who==s.parties[0]?0:1;
    }
    function _testShares(uint256[] calldata h,uint256 t,uint256 root,bool dual,bytes32 seed) internal view {
        require(root==addmod(mulmod(2,h[0],Q),Q-h[1],Q),"root response");
        uint256 n=h.length-2;
        uint256[] memory w=new uint256[](n); for(uint256 i;i<n;++i) w[i]=h[i+2];
        require(_interpolate(w,t,0)==addmod(mulmod(2,h[1],Q),Q-h[0],Q),"watcher root");
        if(!dual) {
            for(uint256 i=t;i<n;++i) require(w[i]==_interpolate(w,t,i+1),"inconsistent sharing");
        } else if(n>t) {
            uint256[] memory factorial=new uint256[](n); factorial[0]=1;
            for(uint256 i=1;i<n;++i) factorial[i]=mulmod(factorial[i-1],i,Q);
            uint256[] memory f=new uint256[](n-t);
            for(uint256 j;j<f.length;++j) f[j]=uint256(sha256(abi.encodePacked("PVGSS-DUAL-NODE-v1",seed,uint32(2),uint32(j))))%Q;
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
    function _add(G1Point memory a,G1Point memory b) internal view returns(G1Point memory r) {
        uint256[4] memory input=[a.X,a.Y,b.X,b.Y]; bool ok;
        assembly {ok:=staticcall(gas(),6,input,128,r,64)} require(ok,"G1 add failed");
    }
    function _mul(G1Point memory a,uint256 k) internal view returns(G1Point memory r) {
        uint256[3] memory input=[a.X,a.Y,k]; bool ok;
        assembly {ok:=staticcall(gas(),7,input,96,r,64)} require(ok,"G1 mul failed");
    }
    function _neg(G1Point memory a) internal pure returns(G1Point memory) {return G1Point(a.X,a.Y==0?0:P-a.Y);}
    function _pair(G1Point[] memory a,G2Point[] memory b) internal view returns(bool) {
        uint256[] memory input=new uint256[](a.length*6);
        for(uint256 i;i<a.length;++i) {uint256 j=i*6; input[j]=a[i].X; input[j+1]=a[i].Y;
            input[j+2]=b[i].X[0]; input[j+3]=b[i].X[1]; input[j+4]=b[i].Y[0]; input[j+5]=b[i].Y[1];}
        uint256[1] memory out; bool ok;
        assembly {ok:=staticcall(gas(),8,add(input,32),mul(mload(input),32),out,32)}
        return ok && out[0]==1;
    }
    function _generator2() internal pure returns(G2Point memory) {
        return G2Point([uint256(11559732032986387107991004021392285783925812861821192530917403151452391805634),10857046999023057135944570762232829481370756359578518086990519993285655852781],
            [uint256(4082367875863433681332203403145435568316851327593401208105741076214120093531),8495653923123431417604973247489272438418190587263600148770280649306958101930]);
    }
}
