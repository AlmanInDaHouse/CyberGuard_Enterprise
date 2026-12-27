import { nearest } from "../near.js";
// What a program's name may be said to resemble, and the people's names that none of it may be near.
import { NAMES } from "./forbidden.js";

const w = (text: string) => text.split(/\s+/).filter(Boolean);

/** Windows' own programs of five letters somebody imitates; at that length every other is near a surname. */
const SHORT = new Set(["lsass", "csrss", "mshta"]);
/** The libraries of Windows' and the programs of common software that are imitated most. */
const MORE =
  w(`kernel32.dll kernelbase.dll advapi32.dll user32.dll ntdll.dll wininet.dll urlmon.dll comsvcs.dll cryptbase.dll
  chrome.exe firefox.exe msedge.exe onedrive.exe winword.exe powerpnt.exe outlook.exe acrord32.exe acrobat.exe discord.exe telegram.exe
  whatsapp.exe anydesk.exe teamviewer.exe`);
/** The folders of Windows somebody imitates. No other folder's name is said to resemble anything. */
export const IMITATED_FOLDERS = ["System32", "SysWOW64", "Windows", "ProgramData", "Program Files"];

/** Surnames and first names from outside Spain, beside the forbidden list's own. By hand. */
export const SURNAMES =
  w(`smith jones williams brown taylor davies evans thomas johnson roberts walker wright robinson thompson white hughes edwards green
  hall wood harris lewis clarke clark jackson turner hill cooper morris ward moore king watson baker harrison morgan patel young allen mitchell
  james anderson phillips lee bell parker davis bennett miller cook cooke shaw campbell carter richardson griffin marshall collins bailey gray
  cox adams nelson carr ellis palmer mason hunt hunter holmes simpson stevens porter webb chapman foster butler barnes russell pearson fisher
  howard stewart sutton burke dixon austin arnold bishop archer weber mueller muller schmidt schneider fischer meyer wagner becker schulz hoffmann
  koch richter klein wolf schroeder neumann schwarz zimmermann braun hofmann hartmann lange schmitt werner krause lehmann koehler maier
  martins silva santos ferreira pereira oliveira costa rodrigues fernandes goncalves gomes lopes marques almeida ribeiro pinto carvalho teixeira
  moreira correia mendes nunes soares vieira monteiro cardoso rocha rossi russo ferrari esposito bianchi romano colombo ricci marino greco bruno
  gallo conti mancini rizzo lombardi moretti barbieri fontana santoro mariani rinaldi caruso ferrara galli martini leone longo gentile
  bernard dubois durand moreau laurent simon michel lefebvre leroy roux bertrand morel fournier girard bonnet dupont lambert fontaine rousseau
  vincent faure mercier blanc guerin boyer garnier chevalier francois legrand gauthier perrin robin clement morin nicolas henry roussel mathieu
  popescu ionescu popa radu dumitru stan stoica gheorghe rusu munteanu matei marinescu ivanov petrov sidorov smirnov kowalski nowak wisniewski
  mohamed ahmed hassan hussein ibrahim mansour rahman khan singh kumar sharma wang zhang chen liu yang huang zhao zhou nguyen tran kim park choi
  jansen devries bakker visser smit mulder peeters janssens maes jacobs mertens willems claes hansen johansen olsen larsen andersen nielsen jensen
  andersson johansson karlsson nilsson eriksson larsson olsson persson svensson gustafsson korhonen virtanen bravo medina coronado mango vela
  requena benitez carmona rojas duran parra soler rovira puig ferrer vila serra roca bosch mora pastor pascual herrero ibanez santana gimenez
  crespo soto rivera arias carrasco rey redondo aguilar aguirre salas mendoza silvestre velasco andrade montero hidalgo caballero nieto lorenzo
  marcelo renata bianca chiara giulia matteo luca marco andrei elena oleg dmitri sergei natasha ingrid astrid sven lars erik nils anders kevin brian
  jason justin brandon jessica jennifer ashley amanda melissa nicole stephanie heather elizabeth rebecca michelle kimberly tiffany samantha
  christopher matthew andrew joshua daniel jonathan nicholas anthony william charles joseph richard robert patrick benjamin alexander gregory
  steven edward george kenneth ronald timothy jeffrey gary larry frank scott raymond dennis jerry tyler aaron henry peter adam nathan zachary walter
  harold kyle carl arthur roger keith jeremy terry lawrence sean christian austin noah ethan bryan ralph roy eugene louis philip johnny bobby`);

/** The words of `files` (each with its source) a name may be said to resemble: none that a person's is near. */
export function imitated(files: Readonly<Record<string, string>>): {
  words: string[];
  dropped: string[];
} {
  const stem = (x: string): string => x.toLowerCase().replace(/\.[a-z]+$/, "");
  const words = new Map<string, string>();
  for (const [word, source] of Object.entries(files)) {
    const s = stem(word);
    if (
      !(source === "windows" && /\.(?:exe|com)$/i.test(word)) &&
      !MORE.includes(word.toLowerCase())
    )
      continue;
    if ((s.length > 5 || SHORT.has(s)) && !words.has(s)) words.set(s, word);
  }
  const dropped: string[] = [];
  for (const name of new Set([...NAMES, ...SURNAMES])) {
    for (let like = nearest(words)(name); like !== null; like = nearest(words)(name)) {
      words.delete(stem(like));
      dropped.push(like);
    }
  }
  return { words: [...words.values()].sort(), dropped };
}
