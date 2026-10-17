import { useRouter } from "next/router";
import { useEffect } from "react";
import { Loading } from "@/components/ui";
import { useSession } from "@/lib/session";

export default function Home() {
  const { status } = useSession();
  const router = useRouter();
  useEffect(() => {
    if (status === "authenticated") void router.replace("/monitors");
    else if (status === "anonymous") void router.replace("/login");
  }, [status, router]);
  return <Loading />;
}
