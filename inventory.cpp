// C++17 / POSIX: same offline vendor database and bounded LAN discovery.
#include <arpa/inet.h>
#include <ifaddrs.h>
#include <net/if.h>
#include <sys/wait.h>
#include <unistd.h>
#include <fcntl.h>
#include <algorithm>
#include <array>
#include <cctype>
#include <cstdio>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <map>
#include <regex>
#include <sstream>
#include <stdexcept>
#include <string>
#include <vector>
#include <thread>
#include <atomic>
using namespace std;
using Records=map<uint32_t,string>;
using Vendors=map<string,string>;
uint32_t address(const string& s) {
    in_addr a{};
    if(inet_pton(AF_INET,s.c_str(),&a)!=1) throw runtime_error("Invalid IPv4 address");
    return ntohl(a.s_addr);
}
string iptext(uint32_t ip) {
    in_addr a{htonl(ip)}; char b[INET_ADDRSTRLEN];
    inet_ntop(AF_INET,&a,b,sizeof b); return b;
}
uint32_t mask(int bits) { return bits?0xffffffffu<<(32-bits):0; }
struct Network { uint32_t base; int bits; bool contains(uint32_t a)const{return (a&mask(bits))==base;} };
Network network(const string& s) {
    size_t slash=s.find('/');
    if(slash==string::npos||!regex_match(s.substr(slash+1),regex("[0-9]{1,2}")))throw runtime_error("Use IPv4 CIDR");
    int bits=stoi(s.substr(slash+1)); auto ip=address(s.substr(0,slash));
    if(bits<24||bits>30||(ip&mask(bits))!=ip)throw runtime_error("Use a canonical /24 to /30 subnet");
    if(!((ip&0xff000000u)==0x0a000000u||(ip&0xfff00000u)==0xac100000u||(ip&0xffff0000u)==0xc0a80000u))
        throw runtime_error("Only RFC1918 private LANs are supported");
    return {ip,bits};
}
bool attached(Network net) {
    ifaddrs* list=nullptr; if(getifaddrs(&list))throw runtime_error("Cannot read interfaces");
    bool ok=false;
    for(auto p=list;p;p=p->ifa_next){
        if(!p->ifa_addr||!p->ifa_netmask||p->ifa_addr->sa_family!=AF_INET||!(p->ifa_flags&IFF_UP))continue;
        auto a=ntohl(reinterpret_cast<sockaddr_in*>(p->ifa_addr)->sin_addr.s_addr);
        auto m=ntohl(reinterpret_cast<sockaddr_in*>(p->ifa_netmask)->sin_addr.s_addr);
        if((m&mask(net.bits))==m&&(net.base&m)==(a&m))ok=true;
    }
    freeifaddrs(list);return ok;
}
string normalise(string mac){
    stringstream in(mac); string part,out;
    while(getline(in,part,':')){
        if(!out.empty())out+=':';
        if(part.size()==1)out+='0';
        for(unsigned char c:part)out+=char(tolower(c));
    }
    return out;
}
Records parse_arp(istream& input){
    regex ip(R"(\b(?:[0-9]{1,3}\.){3}[0-9]{1,3}\b)");
    regex mac(R"((?:[0-9a-fA-F]{1,2}:){5}[0-9a-fA-F]{1,2}(?![0-9a-fA-F:]))");
    Records result;string line;smatch a,b;
    while(getline(input,line)){
        if(!regex_search(line,a,ip)||!regex_search(line,b,mac))continue;
        try{
            auto addr=address(a.str());auto m=normalise(b.str());
            if(!addr||(addr&0xf0000000u)==0xe0000000u||m=="00:00:00:00:00:00"||m=="ff:ff:ff:ff:ff:ff")continue;
            result[addr]=m;
        }catch(const runtime_error&){}
    }
    return result;
}
Vendors load(const string& path){
    ifstream f(path);Vendors result;string line;
    while(getline(f,line)){auto i=line.find('\t');if(i!=string::npos){if(!line.empty()&&line.back()=='\r')line.pop_back();result[line.substr(0,i)]=line.substr(i+1);}}
    return result;
}
string vendor(const string& mac,const Vendors& vendors){
    string hex;for(unsigned char c:mac)if(c!=':')hex+=char(toupper(c));
    int first=stoi(hex.substr(0,2),nullptr,16);
    if(first&1)return "Multicast/broadcast";
    if(first&2)return "Locally administered (vendor not reliable)";
    for(int n:{9,7,6}){auto i=vendors.find(hex.substr(0,n));if(i!=vendors.end())return i->second;}
    return "Unknown";
}
void probe(uint32_t ip){
    string s=iptext(ip);
    // The shell command is built exclusively from inet_ntop's numeric IPv4 output.
#ifdef __APPLE__
    string cmd="/sbin/ping -n -c 1 -W 500 "+s+" >/dev/null 2>&1";
#else
    string cmd="ping -n -c 1 -W 1 "+s+" >/dev/null 2>&1";
#endif
    (void)system(cmd.c_str());
}
void scan(Network net){
    if(!attached(net))throw runtime_error("Subnet is not directly attached");
    atomic<uint32_t> next{net.base+1};uint32_t end=net.base+(1u<<(32-net.bits))-1;
    vector<thread> threads;
    for(int i=0;i<12;++i)threads.emplace_back([&]{while(true){auto ip=next.fetch_add(1);if(ip>=end)break;probe(ip);}});
    for(auto& t:threads)t.join();
}
string quote(const string& s){string out="\"";for(char c:s){if(c=='"')out+='"';out+=c;}return out+'"';}
int main(int argc,char** argv)try{
    string cidr,path="vendors.tsv",csvpath;
    for(int i=1;i<argc;++i){
        string a=argv[i];
        if(a=="--help"){cout<<"Usage: ./inventory [--scan CIDR] [--vendors TSV] [--csv FILE]\n";return 0;}
        if(a=="--test"){
            istringstream data("? (192.168.0.1) at 0:11:22:3:4:5 on en0\n? (192.168.0.2) at (incomplete) on en0\n");
            auto r=parse_arp(data);Vendors v{{"001122","A"},{"0011223","B"},{"001122304","C"}};
            if(r.size()!=1||r.begin()->second!="00:11:22:03:04:05"||vendor("00:11:22:30:40:50",v)!="C"||vendor("02:11:22:30:40:50",v).find("Locally")!=0)return 1;
            try{network("8.8.8.0/24");return 1;}catch(const runtime_error&){}
            cout<<"Fixture tests passed\n";return 0;
        }
        if((a=="--scan"||a=="--vendors"||a=="--csv")&&i+1<argc){
            string v=argv[++i];if(a=="--scan")cidr=v;else if(a=="--vendors")path=v;else csvpath=v;
        }else throw runtime_error("Unknown or incomplete argument: "+a);
    }
    Network net{0,0};if(!cidr.empty()){net=network(cidr);scan(net);}
#ifdef __APPLE__
    FILE* pipe=popen("/usr/sbin/arp -an","r");
#else
    FILE* pipe=popen("arp -an","r");
#endif
    if(!pipe)throw runtime_error("Cannot read ARP cache");
    string data;char buf[4096];while(fgets(buf,sizeof buf,pipe))data+=buf;
    if(pclose(pipe)!=0)throw runtime_error("ARP command failed");
    istringstream input(data);auto records=parse_arp(input);auto vendors=load(path);
    ofstream csv;if(!csvpath.empty()){csv.open(csvpath);if(!csv)throw runtime_error("Cannot open CSV");csv<<"ip,mac,vendor\n";}
    cout<<left<<setw(16)<<"IPv4 address"<<setw(19)<<"MAC address"<<"Vendor\n";
    for(auto& [ip,mac]:records){if(!cidr.empty()&&!net.contains(ip))continue;
        auto name=vendor(mac,vendors);cout<<setw(16)<<iptext(ip)<<setw(19)<<mac<<name<<'\n';
        if(csv.is_open())csv<<quote(iptext(ip))<<','<<quote(mac)<<','<<quote(name)<<'\n';
    }
    if(vendors.empty())cerr<<"No vendor database loaded; run vendor_lookup.py first.\n";
    return 0;
}catch(const exception& e){cerr<<"Error: "<<e.what()<<'\n';return 1;}
