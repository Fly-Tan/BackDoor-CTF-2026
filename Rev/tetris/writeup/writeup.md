# Writeup — tetris (Rev, 250 pts)

> **Source:** [krauq — BackdoorCTF 2026](https://ctf.krauq.com/backdoorctf-2026) (community writeup).
> Text and code are the author's; only paths and local-run notes were adapted to this archive.

- **Challenge:** Rev / tetris — 250 pts, 357 solves · [`../description.md`](../description.md)
- **Handout:** [`../files/`](../files) (1 file)
- **Local instance:** none needed — offline challenge (no live service)

---

## Description

The ELF asks for the best replay, but the obvious board and score match is not enough.

## Solution

Static analysis exposed three score, line, combo and board checkpoints. The first enumerator found a replay that matched the early two but failed the last verifier state. A second enumerator kept the actual piece order and legal rotations and found two final-stage replays with the target board and score. The second one passed the unmodified ELF and printed the flag.

The code generates the accepted replay. Check it against an isolated copy of the supplied ELF with `--replay replay2.txt`.

**Process**

1. Disassemble the ELF's replay verifier and record its three checkpoints: score, cleared lines, combo and board occupancy. A replay matching the visible board and score alone is insufficient.
2. Enumerate legal piece placements and rotations while retaining the actual piece order. The first enumerator satisfied the first two milestones but failed the third under the unmodified verifier.
3. Enumerate the final stage separately under its full state. Two replays match the decoded target board and score; the second passes the sandboxed ELF with `--replay` and prints the flag.

Enumerates replay inputs against the checkpoint boards recovered from the binary.

```cpp
// Searches for replays matching the statically decoded checkpoint boards.
// Statically decoded boards are checked without executing challenge.elf.
#include <array>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <unordered_map>
#include <vector>
using Board = std::array<uint16_t, 20>;
struct Move { uint8_t r, x; };
struct Shape { std::array<uint16_t, 4> row; int h, w; };
static constexpr int seq[30] = {0,1,5,3,4,6,2,3,0,6,2,5,4,1,6,2,5,4,0,3,1,5,2,4,3,1,6,0,3,0};
static constexpr uint16_t masks[7][4][4] = {
 {{15,0,0,0},{1,1,1,1},{15,0,0,0},{1,1,1,1}},
 {{3,3,0,0},{3,3,0,0},{3,3,0,0},{3,3,0,0}},
 {{2,7,0,0},{1,3,1,0},{7,2,0,0},{2,3,2,0}},
 {{6,3,0,0},{1,3,2,0},{6,3,0,0},{1,3,2,0}},
 {{3,6,0,0},{2,3,1,0},{3,6,0,0},{2,3,1,0}},
 {{1,7,0,0},{3,1,1,0},{7,4,0,0},{2,2,3,0}},
 {{4,7,0,0},{1,1,3,0},{7,1,0,0},{3,2,2,0}}
};
static const Board targets[3] = {
 {0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,8,778,654},
 {0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,64,192,511,1019,767},
 {0,0,0,0,0,0,0,0,0,0,0,0,1,1,11,15,783,974,1019,767}
};
static Shape shapes[7][4];
static void init_shapes() {
 for(int p=0;p<7;p++) for(int r=0;r<4;r++) {
  Shape &s=shapes[p][r];
  s.h=0;s.w=0;
  for(int i=0;i<4;i++) {s.row[i]=masks[p][r][i]; if(s.row[i])s.h=i+1;
   for(int j=0;j<4;j++)if(s.row[i]&(1<<j))if(j+1>s.w)s.w=j+1;}
 }
}
static bool canonical(int p,int r) {
 for(int i=0;i<r;i++) if(shapes[p][i].row==shapes[p][r].row)return false;
 return true;
}
struct Hash { size_t operator()(const Board &b) const noexcept {
 uint64_t h=0x9e3779b97f4a7c15ULL;
 for(auto row:b) {h^=row+0x9e3779b97f4a7c15ULL+(h<<6)+(h>>2);}
 return h;
}};
static bool place(const Board &b,int p,int r,int x,Board &out,int &cleared) {
 const auto &s=shapes[p][r];
 if(x+s.w>10)return false;
 std::array<uint16_t,4> sh{};
 for(int i=0;i<s.h;i++)sh[i]=s.row[i]<<x;
 auto fits=[&](int y){if(y+s.h>20)return false;for(int i=0;i<s.h;i++)if(b[y+i]&sh[i])return false;return true;};
 if(!fits(0))return false;
 int y=0;while(fits(y+1))y++;
 out=b;for(int i=0;i<s.h;i++)out[y+i]|=sh[i];
 Board tmp{};int n=19;cleared=0;
 for(int i=19;i>=0;i--)if(out[i]==1023)cleared++;else tmp[n--]=out[i];
 out=tmp;return true;
}
using Map=std::unordered_map<Board,uint64_t,Hash>;
static Map front;
static Move reverse_moves[30];
static Move found_moves[30];
static uint64_t nodes=0;
static int begin_step,mid_step,end_step;
static int min_total_lines,max_total_lines;
static bool matched=false;
static int matches=0;
static uint64_t rejected_score=0;
static Board stage_start;
static int stage_number;
static void search_back(const Board &b,int step) {
 if(matches>=10000)return;
 if(step<mid_step) {
  auto it=front.find(b);
  if(it==front.end())return;
  uint64_t path=it->second;
  for(int i=mid_step-1;i>=begin_step;i--) {int action=path&63;path>>=6;found_moves[i]={uint8_t(action/10),uint8_t(action%10)};}
  for(int i=mid_step;i<end_step;i++)found_moves[i]=reverse_moves[i];
  Board check=stage_start;int total_score=0,combo=stage_number==2?2:0;
  for(int i=begin_step;i<end_step;i++){
   Board nb;int c;auto m=found_moves[i];
   if(!place(check,seq[i],m.r,m.x,nb,c))return;
   if(c){combo++;total_score+=100*c+50*(combo-1);}else combo=0;
   check=nb;
  }
  int expected=stage_number==1?350:(stage_number==2?200:300);
  if(check!=targets[stage_number-1] || total_score!=expected){
   if(rejected_score<20)std::fprintf(stderr,"candidate: score=%d combo=%d board_ok=%d\n",total_score,combo,check==targets[stage_number-1]);
   rejected_score++;return;
  }
  for(int i=begin_step;i<end_step;i++)std::printf("%d %d%c",found_moves[i].r,found_moves[i].x,i+1==end_step?'\n':' ');
  matches++;matched=true;return;
 }
 nodes++;
 if(nodes%1000000==0)std::fprintf(stderr,"reverse nodes %llu at step %d\n",(unsigned long long)nodes,step);
 const int p=seq[step];
 int mass=0;for(auto row:b)mass+=__builtin_popcount((unsigned)row);
 int total_clears=(4*(step+1)-mass)/10;
 if(total_clears<min_total_lines || total_clears>max_total_lines || (4*(step+1)-mass)%10)return;
 for(int r=0;r<4;r++) {if(!canonical(p,r))continue;const Shape &s=shapes[p][r];
  for(int x=0;x<=10-s.w;x++) {
   uint16_t sh[4];for(int i=0;i<s.h;i++)sh[i]=s.row[i]<<x;
   for(int y=0;y<=20-s.h;y++) {
    for(int mask=0;mask<(1<<s.h);mask++) {
     int c=__builtin_popcount((unsigned)mask);
     if(c>total_clears-min_total_lines || (c && b[c-1]))continue;
     Board filled{};int j=c;
     for(int i=0;i<20;i++)filled[i]=(i>=y&&i<y+s.h&&(mask&(1<<(i-y))))?1023:b[j++];
     // The expression above must not consume beyond the survivor array.
     bool okay=true;
     for(int i=0;i<20;i++) {
      bool inserted=(i>=y&&i<y+s.h&&(mask&(1<<(i-y))));
      if((filled[i]==1023)!=inserted){okay=false;break;}
     }
     if(!okay)continue;
     for(int i=0;i<s.h;i++)if((filled[y+i]&sh[i])!=sh[i]){okay=false;break;}
     if(!okay)continue;
     Board before=filled;
     for(int i=0;i<s.h;i++)before[y+i]^=sh[i];
     for(int i=0;i<20;i++)if(before[i]==1023){okay=false;break;}
     if(!okay)continue;
     if(y+s.h<20) {
      bool collides=false;
      for(int i=0;i<s.h;i++)if(before[y+1+i]&sh[i]){collides=true;break;}
      if(!collides)continue;
     }
     Board verification;int verified_clears;
     if(!place(before,p,r,x,verification,verified_clears) || verification!=b || verified_clears!=c)continue;
     reverse_moves[step]={uint8_t(r),uint8_t(x)};
     search_back(before,step-1);
     if(matches>=10000)return;
    }
   }
  }
 }
}
int main(int argc,char **argv) {
 init_shapes();
 if(argc!=2){std::fprintf(stderr,"usage: solver STAGE(1..3)\n");return 2;}
 int stage=std::atoi(argv[1]);if(stage<1||stage>3)return 2;
 stage_number=stage;
 begin_step=(stage-1)*10;mid_step=begin_step+5;end_step=begin_step+10;
 min_total_lines=stage==1?0:(stage==2?3:5);
 max_total_lines=stage==1?3:(stage==2?5:8);
 Board start=stage==1?Board{}:targets[stage-2];
 stage_start=start;
 front.emplace(start,0);
 for(int step=begin_step;step<mid_step;step++) {
  Map next;next.reserve(front.size()*12);
  for(auto &[b,path]:front) {
   int p=seq[step];for(int r=0;r<4;r++) {if(!canonical(p,r))continue;
    for(int x=0;x<=10-shapes[p][r].w;x++) {Board nb;int c;
     if(place(b,p,r,x,nb,c))next.emplace(nb,(path<<6)|(r*10+x));
    }
   }
  }
  front.swap(next);
  std::fprintf(stderr,"forward %d: %zu states\n",step+1,front.size());
 }
 search_back(targets[stage-1],end_step-1);
 std::fprintf(stderr,"reverse nodes: %llu\n",(unsigned long long)nodes);
 std::fprintf(stderr,"rejected checkpoint candidates: %llu\n",(unsigned long long)rejected_score);
 if(!matched)return 1;
 if(stage==3)return 0;
 Board check=start;int total=0;
 for(int i=begin_step;i<end_step;i++) {
  Board nb;int c;auto m=found_moves[i];
  if(!place(check,seq[i],m.r,m.x,nb,c)){std::fprintf(stderr,"verification failed at %d\n",i);return 3;}
  total+=c;check=nb;std::printf("%d %d %d # lines=%d\n",i,m.r,m.x,c);
 }
 if(check!=targets[stage-1]){std::fprintf(stderr,"target mismatch\n");return 3;}
 std::fprintf(stderr,"verified stage %d, lines %d\n",stage,total);
}
```

**Flag:** `flag{vmception!}`
